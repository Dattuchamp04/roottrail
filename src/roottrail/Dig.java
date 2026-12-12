package roottrail;

import java.net.*;
import java.util.*;

/**
 * rt-dig : a dig-compatible DNS client.
 *   rt-dig www.bnmit.in                 (asks the RootTrail resolver, 127.0.0.1:1053)
 *   rt-dig bnmit.in MX
 *   rt-dig bigtxt.bnmit.in TXT          (watch UDP truncation -> TCP retry)
 *   rt-dig exam.vtu.ac.in +trace        (perform the iterative walk yourself)
 *   rt-dig @127.0.0.30 www.bnmit.in +norec   (talk straight to an authoritative server)
 *   rt-dig www.bnmit.in +tls            (encrypted, DNS-over-TLS, RFC 7858)
 *   rt-dig www.bnmit.in +https          (encrypted, DNS-over-HTTPS, RFC 8484)
 *   rt-dig www.bnmit.in +dnssec         (ask for signatures and show the AD flag)
 */
public class Dig {

    public static void main(String[] args) throws Exception {
        String server = "127.0.0.1", name = null; int port = 1053, type = RRType.A;
        boolean tcp = false, rec = true, trace = false, shortOut = false, internet = false;
        boolean portGiven = false, tls = false, https = false, dnssec = false;

        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a.startsWith("@")) server = a.substring(1);
            else if (a.equals("-p")) { port = Integer.parseInt(args[++i]); portGiven = true; }
            else if (a.equals("+tcp")) tcp = true;
            else if (a.equals("+norec")) rec = false;
            else if (a.equals("+trace")) trace = true;
            else if (a.equals("+short")) shortOut = true;
            else if (a.equals("+tls"))    { tls = true;  if (!portGiven) port = 8853; }
            else if (a.equals("+https"))  { https = true; if (!portGiven) port = 8443; }
            else if (a.equals("+dnssec")) dnssec = true;
            else if (a.equals("--internet")) internet = true;
            else if (RRType.parse(a) > 0 && name != null) type = RRType.parse(a);
            else name = a;
        }
        if (name == null) { System.out.println("usage: rt-dig [@server] [-p port] name [type] [+tcp] [+norec] [+trace] [+short] [+tls] [+https] [+dnssec]"); return; }

        if (internet) Net.mode = "internet"; else Net.loadModeFile();
        if (trace) { trace(DnsMessage.norm(name), type, internet); return; }

        // talking to a simulated authoritative server by its IP -> use the network map
        InetSocketAddress ep;
        if (!server.equals("127.0.0.1") && !portGiven && server.startsWith("127.")) ep = Net.endpoint(server);
        else ep = new InetSocketAddress(InetAddress.getByName(server), port);

        if (!shortOut) {
            System.out.println();
            System.out.println("; <<>> RootTrail rt-dig <<>> " + name + " " + RRType.name(type)
                    + " @" + ep.getHostString() + "#" + ep.getPort() + (rec ? "" : " +norec") + (tcp ? " +tcp" : "")
                    + (tls ? " +tls" : "") + (https ? " +https" : "") + (dnssec ? " +dnssec" : ""));
        }
        if (tls || https) {
            long t0 = System.nanoTime();
            DnsMessage q = DnsMessage.query(name, type);
            q.rd = rec;
            q.id = new java.util.Random().nextInt(65536);
            if (dnssec) Edns.requestDnssec(q, Edns.MAX_UDP_PAYLOAD);
            byte[] wire = q.encode(65535);
            byte[] back = tls ? Secure.overTls(server, port, wire)
                              : Secure.overHttps(server, port, wire);
            double ms = (System.nanoTime() - t0) / 1e6;
            DnsMessage m = DnsMessage.decode(back, back.length);
            if (shortOut) { for (Record x : m.answers) System.out.println(x.data); return; }
            print(m);
            System.out.printf(";; Query time: %.2f msec%n", ms);
            System.out.println(";; SERVER: " + server + "#" + port
                    + (tls ? " (DNS-over-TLS, RFC 7858)" : " (DNS-over-HTTPS, RFC 8484)"));
            System.out.println(";; MSG SIZE  rcvd: " + back.length);
            System.out.println();
            return;
        }

        DnsClient.Reply r = DnsClient.query(ep, name, type, rec, tcp, 3000, dnssec);
        if (r.wasTruncated && !shortOut) System.out.println(";; Truncated, retrying in TCP mode.");
        if (shortOut) { for (Record x : r.msg.answers) System.out.println(x.data); return; }
        print(r.msg);
        System.out.printf(";; Query time: %.2f msec%n", r.ms);
        System.out.println(";; SERVER: " + ep.getHostString() + "#" + ep.getPort() + " (" + (r.viaTcp ? "TCP" : "UDP") + ")");
        System.out.println(";; MSG SIZE  rcvd: " + r.size);
        System.out.println();
    }

    static void print(DnsMessage m) {
        List<String> f = new ArrayList<>();
        if (m.qr) f.add("qr"); if (m.aa) f.add("aa"); if (m.tc) f.add("tc");
        if (m.rd) f.add("rd"); if (m.ra) f.add("ra"); if (m.ad) f.add("ad");
        System.out.println(";; ->>HEADER<<- opcode: QUERY, status: " + m.rcodeName() + ", id: " + m.id);
        System.out.println(";; flags: " + String.join(" ", f) + "; QUERY: " + m.questions.size()
                + ", ANSWER: " + m.answers.size() + ", AUTHORITY: " + m.authority.size()
                + ", ADDITIONAL: " + m.additional.size());
        System.out.println();
        System.out.println(";; QUESTION SECTION:");
        for (DnsMessage.Question q : m.questions)
            System.out.printf(";%-35s IN  %s%n", q.name, RRType.name(q.type));
        section("ANSWER", m.answers); section("AUTHORITY", m.authority); section("ADDITIONAL", m.additional);
        System.out.println();
    }

    private static void section(String title, List<Record> rs) {
        if (rs.isEmpty()) return;
        System.out.println();
        System.out.println(";; " + title + " SECTION:");
        for (Record r : rs) System.out.println(r);
    }

    /** dig +trace: the client itself walks root -> TLD -> authoritative. */
    static void trace(String name, int type, boolean internet) throws Exception {
        List<String> servers = new ArrayList<>(internet
                ? List.of(Resolver.INTERNET_ROOTS) : List.of("127.0.0.10"));
        String zone = ".";
        System.out.println();
        System.out.println("; <<>> RootTrail rt-dig <<>> " + name + " " + RRType.name(type) + " +trace");
        for (int step = 1; step <= 15; step++) {
            DnsClient.Reply r = null; String used = null;
            for (String s : servers) {
                try { r = DnsClient.query(Net.endpoint(s), name, type, false, false, 2000); used = s; break; }
                catch (Exception ignored) { }
            }
            if (r == null) { System.out.println(";; all servers for " + zone + " timed out"); return; }
            DnsMessage m = r.msg;
            System.out.println();
            System.out.printf(";; step %d  asked the %s server %s  (%.2f ms, %s, %d bytes)%n",
                    step, zone.equals(".") ? "ROOT" : zone, used, r.ms, r.viaTcp ? "TCP" : "UDP", r.size);
            if (!m.answers.isEmpty() || m.rcode != 0 || m.aa) {
                for (Record x : m.answers) System.out.println(x);
                if (m.rcode != 0) System.out.println(";; status: " + m.rcodeName());
                if (m.answers.isEmpty() && m.rcode == 0) System.out.println(";; NODATA (name exists, no " + RRType.name(type) + " record)");
                Record last = m.answers.isEmpty() ? null : m.answers.get(m.answers.size() - 1);
                if (last != null && last.type == RRType.CNAME && type != RRType.CNAME) {
                    System.out.println(";; CNAME points outside this zone -> restarting trace for " + last.data);
                    name = last.data; zone = "."; servers = new ArrayList<>(internet ? List.of(Resolver.INTERNET_ROOTS) : List.of("127.0.0.10"));
                    continue;
                }
                System.out.println();
                return;
            }
            List<String> next = new ArrayList<>();
            Set<String> nsNames = new LinkedHashSet<>();
            for (Record x : m.authority) if (x.type == RRType.NS) { System.out.println(x); nsNames.add(x.data); zone = x.name; }
            for (Record x : m.additional) if (x.type == RRType.A && nsNames.contains(x.name)) { System.out.println(x); next.add(x.data); }
            if (next.isEmpty()) {
                for (String ns : nsNames) {
                    DnsClient.Reply g = DnsClient.query(new InetSocketAddress("127.0.0.1", 1053), ns, RRType.A, true, false, 3000);
                    for (Record x : g.msg.answers) if (x.type == RRType.A) next.add(x.data);
                    if (!next.isEmpty()) { System.out.println(";; (glue-less: looked up " + ns + " separately)"); break; }
                }
            }
            if (next.isEmpty()) { System.out.println(";; dead end: no address for the next name server"); return; }
            servers = next;
        }
    }
}
