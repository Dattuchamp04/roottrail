package roottrail;

import com.sun.net.httpserver.*;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.*;
import java.util.concurrent.Executors;
import javax.net.ssl.*;

/**
 * The two encrypted ways to reach this resolver.
 *
 * Plain DNS travels in clear text on port 53, so anybody on the path - a
 * cafe router, an ISP, a campus proxy - can read every name you look up and
 * can rewrite the reply. DNSSEC stops the rewriting but not the reading:
 * signatures prove the answer is genuine, they do not hide the question.
 * Encrypting the transport is what hides it.
 *
 *   DoT  (RFC 7858)  port 853  DNS over TLS. The same length-prefixed
 *                              messages as DNS over TCP, inside a TLS
 *                              session. Easy to recognise, easy to block.
 *
 *   DoH  (RFC 8484)  port 443  DNS inside HTTPS at /dns-query, as
 *                              GET ?dns=<base64url> or POST with
 *                              content-type application/dns-message.
 *                              Indistinguishable from ordinary web traffic.
 *
 * Both carry exactly the same wire-format message as UDP does, so the
 * resolver's logic is untouched: only the pipe changes.
 */
public class Encrypted {

    private final Resolver resolver;
    public  volatile long dotQueries = 0, dohQueries = 0;

    public Encrypted(Resolver resolver) { this.resolver = resolver; }

    // =====================================================================
    //  DNS over TLS   (RFC 7858)
    // =====================================================================

    public void startDot(String bind, int port) throws Exception {
        SSLServerSocketFactory f = Crypto.serverContext().getServerSocketFactory();
        SSLServerSocket ss = (SSLServerSocket) f.createServerSocket(
                port, 64, java.net.InetAddress.getByName(bind));
        ss.setEnabledProtocols(new String[] { "TLSv1.3", "TLSv1.2" });

        Thread t = new Thread(() -> {
            var pool = Executors.newFixedThreadPool(32);
            while (!ss.isClosed()) {
                try {
                    SSLSocket c = (SSLSocket) ss.accept();
                    pool.submit(() -> handleDot(c));
                } catch (IOException e) { if (!ss.isClosed()) continue; }
            }
        }, "dot-accept");
        t.setDaemon(true);
        t.start();
    }

    /** One DoT connection can carry many queries, each length-prefixed. */
    private void handleDot(SSLSocket c) {
        try (c) {
            c.setSoTimeout(30000);
            // Without this, a small reply waits for Nagle's algorithm to pair
            // it with more data while the client's delayed ACK waits for the
            // reply - roughly 40 ms of each side waiting for the other.
            c.setTcpNoDelay(true);
            DataInputStream in = new DataInputStream(new BufferedInputStream(c.getInputStream()));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(c.getOutputStream()));
            while (true) {
                int len = in.readUnsignedShort();
                byte[] req = new byte[len];
                in.readFully(req);
                byte[] resp = resolver.answerClient(req, 65535,
                        c.getInetAddress().getHostAddress(), "dot");
                if (resp == null) return;
                dotQueries++;
                out.writeShort(resp.length);
                out.write(resp);
                out.flush();
            }
        } catch (EOFException | java.net.SocketTimeoutException e) {
            // the client hung up, which is how a DoT session normally ends
        } catch (Exception e) {
            // a handshake failure here means a client that does not trust our
            // certificate; nothing to do but close
        }
    }

    // =====================================================================
    //  DNS over HTTPS   (RFC 8484)
    // =====================================================================

    public void startDoh(String bind, int port) throws Exception {
        HttpsServer s = HttpsServer.create(new InetSocketAddress(bind, port), 64);
        s.setHttpsConfigurator(new HttpsConfigurator(Crypto.serverContext()));
        s.createContext("/dns-query", this::handleDoh);
        s.createContext("/", ex -> respond(ex, 404, "text/plain", "try /dns-query".getBytes()));
        s.setExecutor(Executors.newFixedThreadPool(16));
        s.start();
    }

    private void handleDoh(HttpExchange ex) throws IOException {
        try {
            byte[] req;
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                // RFC 8484 s4.1: the message is base64url in the "dns" parameter,
                // with the padding stripped off.
                String dns = param(ex.getRequestURI(), "dns");
                if (dns == null) { respond(ex, 400, "text/plain", "missing ?dns=".getBytes()); return; }
                req = java.util.Base64.getUrlDecoder().decode(pad(dns));
            } else if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                req = ex.getRequestBody().readAllBytes();
            } else {
                respond(ex, 405, "text/plain", "GET or POST".getBytes()); return;
            }

            byte[] resp = resolver.answerClient(req, 65535,
                    ex.getRemoteAddress().getAddress().getHostAddress(), "doh");
            if (resp == null) { respond(ex, 400, "text/plain", "bad query".getBytes()); return; }
            dohQueries++;

            // a DoH cache must not outlive the shortest TTL in the reply
            long ttl = minTtl(resp);
            ex.getResponseHeaders().add("cache-control", "max-age=" + ttl);
            respond(ex, 200, "application/dns-message", resp);
        } catch (Exception e) {
            respond(ex, 500, "text/plain", "error".getBytes());
        }
    }

    private static long minTtl(byte[] wire) {
        try {
            DnsMessage m = DnsMessage.decode(wire, wire.length);
            long t = Long.MAX_VALUE;
            for (Record r : m.answers) t = Math.min(t, r.ttl);
            return t == Long.MAX_VALUE ? 0 : Math.max(0, t);
        } catch (Exception e) { return 0; }
    }

    private static String param(URI uri, String key) {
        String q = uri.getRawQuery();
        if (q == null) return null;
        for (String kv : q.split("&")) {
            int i = kv.indexOf('=');
            if (i > 0 && kv.substring(0, i).equals(key)) return kv.substring(i + 1);
        }
        return null;
    }

    private static String pad(String b64url) {
        int rem = b64url.length() % 4;
        return rem == 0 ? b64url : b64url + "====".substring(rem);
    }

    private static void respond(HttpExchange ex, int code, String type, byte[] body) {
        try {
            ex.getResponseHeaders().add("content-type", type);
            ex.sendResponseHeaders(code, body.length);
            try (OutputStream o = ex.getResponseBody()) { o.write(body); }
        } catch (IOException ignored) { }
    }
}
