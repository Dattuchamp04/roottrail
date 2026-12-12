package roottrail;

import java.io.*;
import java.net.*;
import javax.net.ssl.*;

/** Client side of the two encrypted transports, used by rt-dig +tls and +https. */
public final class Secure {

    /** DNS over TLS (RFC 7858): the TCP framing, inside a TLS session. */
    public static byte[] overTls(String host, int port, byte[] query) throws Exception {
        SSLSocketFactory f = Crypto.clientContext().getSocketFactory();
        try (SSLSocket s = (SSLSocket) f.createSocket()) {
            s.connect(new InetSocketAddress(host, port), 5000);
            s.setSoTimeout(5000);
            s.setTcpNoDelay(true);          // see the note in Encrypted.handleDot
            s.startHandshake();
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            out.writeShort(query.length);
            out.write(query);
            out.flush();
            DataInputStream in = new DataInputStream(s.getInputStream());
            byte[] back = new byte[in.readUnsignedShort()];
            in.readFully(back);
            return back;
        }
    }

    /** DNS over HTTPS (RFC 8484), POST form: the message is the request body. */
    public static byte[] overHttps(String host, int port, byte[] query) throws Exception {
        URL url = new URL("https://" + host + ":" + port + "/dns-query");
        HttpsURLConnection c = (HttpsURLConnection) url.openConnection(Proxy.NO_PROXY);
        c.setSSLSocketFactory(Crypto.clientContext().getSocketFactory());
        c.setHostnameVerifier((h, sess) -> true);   // self-signed cert, pinned by file
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setRequestProperty("content-type", "application/dns-message");
        c.setRequestProperty("accept", "application/dns-message");
        c.setConnectTimeout(5000);
        c.setReadTimeout(5000);
        try (OutputStream o = c.getOutputStream()) { o.write(query); }
        if (c.getResponseCode() != 200) throw new IOException("DoH HTTP " + c.getResponseCode());
        try (InputStream i = c.getInputStream()) { return i.readAllBytes(); }
    }

    private Secure() {}
}
