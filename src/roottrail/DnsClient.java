package roottrail;

import java.io.*;
import java.net.*;
import java.security.SecureRandom;

/** Stub-resolver transport used by rt-dig and the benchmark: UDP first, TCP on TC=1. */
public class DnsClient {
    public static class Reply {
        public DnsMessage msg; public double ms; public boolean viaTcp, wasTruncated; public int size;
    }
    private static final SecureRandom RNG = new SecureRandom();

    public static Reply query(InetSocketAddress server, String name, int type, boolean rd,
                              boolean forceTcp, int timeoutMs) throws IOException {
        return query(server, name, type, rd, forceTcp, timeoutMs, false);
    }

    /** With dnssecOk, attach an EDNS(0) OPT record carrying the DO bit. */
    public static Reply query(InetSocketAddress server, String name, int type, boolean rd,
                              boolean forceTcp, int timeoutMs, boolean dnssecOk) throws IOException {
        DnsMessage q = DnsMessage.query(name, type);
        q.rd = rd;
        q.id = RNG.nextInt(65536);
        if (dnssecOk) Edns.requestDnssec(q, Edns.DEFAULT_UDP_PAYLOAD);
        Reply rep = new Reply();
        long t0 = System.nanoTime();

        if (!forceTcp) {
            try (DatagramSocket s = new DatagramSocket()) {
                s.setSoTimeout(timeoutMs);
                byte[] w = q.encode(dnssecOk ? Edns.DEFAULT_UDP_PAYLOAD : 512);
                byte[] buf = new byte[4096];
                for (int attempt = 0; attempt < 3 && rep.msg == null; attempt++) {
                    s.send(new DatagramPacket(w, w.length, server));
                    try {
                        while (true) {
                            DatagramPacket p = new DatagramPacket(buf, buf.length);
                            s.receive(p);
                            DnsMessage m = DnsMessage.decode(p.getData(), p.getLength());
                            if (m.id == q.id && m.qr) { rep.msg = m; rep.size = p.getLength(); break; }
                        }
                    } catch (SocketTimeoutException ignored) { }
                }
            }
            if (rep.msg == null) throw new SocketTimeoutException("no reply from " + server);
            if (!rep.msg.tc) { rep.ms = (System.nanoTime() - t0) / 1e6; return rep; }
            rep.wasTruncated = true;
        }

        try (Socket s = new Socket()) {                       // RFC 1035 s4.2.2 framing
            s.connect(server, timeoutMs);
            s.setSoTimeout(timeoutMs);
            byte[] w = q.encode(65535);
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            out.writeShort(w.length); out.write(w); out.flush();
            DataInputStream in = new DataInputStream(s.getInputStream());
            int len = in.readUnsignedShort();
            byte[] b = new byte[len];
            in.readFully(b);
            rep.msg = DnsMessage.decode(b, len);
            rep.size = len;
            rep.viaTcp = true;
        }
        rep.ms = (System.nanoTime() - t0) / 1e6;
        return rep;
    }
}
