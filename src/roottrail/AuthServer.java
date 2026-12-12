package roottrail;

import java.io.*;
import java.net.*;
import java.util.concurrent.*;

/**
 * Authoritative name server for a single zone.
 * Serves the same zone over UDP (classic 512-byte limit) and TCP
 * (2-byte length-prefixed framing, RFC 1035 s4.2.2) so that truncated
 * UDP answers can be retried over a stream connection.
 */
public class AuthServer {

    public static final int UDP_LIMIT = 512;

    private final Zone zone;
    private final String ip, label;
    private final ExecutorService pool = Executors.newFixedThreadPool(8);
    private volatile boolean running = true;
    public  volatile boolean verbose = true;
    public  volatile long wanDelayMs = 0;        // emulated propagation delay (--wan)
    private final ScheduledExecutorService delayer = Executors.newScheduledThreadPool(2);

    public AuthServer(Zone z, String ip, String label) { zone = z; this.ip = ip; this.label = label; }

    public void start() throws IOException {
        InetSocketAddress at = Net.endpoint(ip);
        DatagramSocket udp = new DatagramSocket(at);
        ServerSocket   tcp = new ServerSocket();
        tcp.setReuseAddress(true);
        tcp.bind(at);

        Thread u = new Thread(() -> udpLoop(udp), "auth-udp-" + label);
        Thread t = new Thread(() -> tcpLoop(tcp), "auth-tcp-" + label);
        u.setDaemon(true); t.setDaemon(true); u.start(); t.start();
        System.out.printf("  %-13s %-15s zone %-12s %3d records   UDP+TCP %s%n",
                label, ip, zone.origin, zone.size(), at);
    }

    private void udpLoop(DatagramSocket s) {
        byte[] buf = new byte[4096];
        while (running) {
            try {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                s.receive(p);
                byte[] req = java.util.Arrays.copyOf(p.getData(), p.getLength());
                SocketAddress from = p.getSocketAddress();
                pool.submit(() -> {
                    byte[] out = handle(req, req.length, UDP_LIMIT, "udp");
                    if (out == null) return;
                    Runnable tx = () -> { try { s.send(new DatagramPacket(out, out.length, from)); }
                                          catch (IOException ignored) { } };
                    if (wanDelayMs > 0) delayer.schedule(tx, wanDelayMs, TimeUnit.MILLISECONDS);
                    else tx.run();
                });
            } catch (IOException e) { if (running) e.printStackTrace(); }
        }
    }

    private void tcpLoop(ServerSocket ss) {
        while (running) {
            try {
                Socket c = ss.accept();
                pool.submit(() -> {
                    try (c; DataInputStream in = new DataInputStream(c.getInputStream());
                         DataOutputStream out = new DataOutputStream(c.getOutputStream())) {
                        c.setSoTimeout(5000);
                        int len = in.readUnsignedShort();
                        byte[] req = new byte[len];
                        in.readFully(req);
                        byte[] resp = handle(req, len, 65535, "tcp");
                        if (wanDelayMs > 0) try { Thread.sleep(wanDelayMs); } catch (InterruptedException ignored) { }
                        if (resp != null) { out.writeShort(resp.length); out.write(resp); out.flush(); }
                    } catch (IOException ignored) { }
                });
            } catch (IOException e) { if (running) e.printStackTrace(); }
        }
    }

    byte[] handle(byte[] req, int len, int limit, String proto) {
        DnsMessage q;
        try { q = DnsMessage.decode(req, len); }
        catch (Exception e) { return null; }                     // malformed -> drop
        DnsMessage r = q.reply();
        r.ra = false;                                            // authoritative-only server
        Edns edns = Edns.of(q);
        if (q.questions.isEmpty()) { r.rcode = DnsMessage.RCODE_FORMERR; return r.encode(limit); }

        DnsMessage.Question qq = q.questions.get(0);
        Zone.Kind k = zone.resolve(qq, r);

        // DNSSEC records travel only when the client set the DO bit
        if (edns.dnssecOk && zone.isSigned()) zone.attachSignatures(r);
        else Edns.stripDnssec(r);
        Edns.respond(r, edns, zone.isSigned());

        // EDNS(0) lets the client accept a bigger datagram than the 1987 limit
        if (proto.equals("udp")) limit = Math.max(limit, Edns.replyLimit(edns));
        byte[] out = r.encode(limit);

        if (verbose) {
            String detail = switch (k) {
                case REFERRAL -> "REFERRAL -> " + r.authority.get(0).name + " ("
                        + r.authority.get(0).data + (r.additional.isEmpty() ? ""
                        : " @" + r.additional.get(0).data) + ")";
                case ANSWER   -> "ANSWER   " + r.answers.size() + " rr  AA"
                        + (edns.dnssecOk && zone.isSigned() ? " +RRSIG" : "");
                case NXDOMAIN -> "NXDOMAIN AA";
                case NODATA   -> "NODATA   AA";
                case REFUSED  -> "REFUSED";
            };
            boolean trunc = (out[2] & 0x02) != 0;
            System.out.printf("[%-11s] %s  %-26s %-5s %s%s%n", label, proto.toUpperCase(),
                    qq.name, RRType.name(qq.type), detail,
                    trunc ? "   [TC=1: " + r.encode(65535).length + " B > 512 B, retry over TCP]" : "");
        }
        return out;
    }
}
