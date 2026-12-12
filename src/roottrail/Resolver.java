package roottrail;

import java.io.*;
import java.net.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * RootTrail recursive resolver.
 *
 * Clients (dig, nslookup, the OS, a browser) send it one recursive query;
 * it performs the full ITERATIVE walk of the naming tree on their behalf:
 *
 *      root  ->  TLD  ->  second-level  ->  ...  ->  authoritative answer
 *
 * following referrals and glue, chasing CNAMEs across zones, resolving
 * glue-less name servers, retrying over TCP when an answer is truncated,
 * and caching everything (positive and negative) for its TTL.
 */
public class Resolver {

    // ---- result of one resolution ------------------------------------------
    public static class Hop {
        public String zone, server, proto, outcome; public double ms;
        Map<String, Object> json() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("zone", zone); m.put("server", server); m.put("proto", proto);
            m.put("outcome", outcome); m.put("ms", Math.round(ms * 100) / 100.0);
            return m;
        }
    }

    public static class Result {
        public int rcode = DnsMessage.RCODE_NOERROR;
        public final List<Record> answers = new ArrayList<>(), authority = new ArrayList<>();
        public final List<Hop> trail = new ArrayList<>();
        public boolean fromCache = true, blocked = false;
        public DnsSec.Status dnssec = DnsSec.Status.INSECURE;
        public Dga.Score threat;
    }

    private record NsSet(String zone, List<String> ips) {}

    // ---- configuration -------------------------------------------------------
    static final String[] INTERNET_ROOTS = {
        "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10",
        "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30",
        "193.0.14.129", "199.7.83.42", "202.12.27.33" };

    public  final DnsCache cache = new DnsCache(20000);
    public  Validator validator;                     // null until DNSSEC is switched on
    public  boolean dnssec = false;
    public  Encrypted encrypted;                     // DoT + DoH listeners, null when off
    public  Dga dga;                                 // null when the model could not be loaded
    public  final Dga.Burst burst = new Dga.Burst(60_000, 20);
    public  final Map<String, DnsSec.Status> dnssecMemo = new java.util.concurrent.ConcurrentHashMap<>();
    public  final Stats stats = new Stats();
    private final List<String> roots;
    private final Blocklist blocklist;
    private final SecureRandom rng = new SecureRandom();
    private final int timeoutMs;
    public  final AtomicLong upstream = new AtomicLong(), tcpFallbacks = new AtomicLong(),
                             spoofDropped = new AtomicLong();
    public  boolean verbose = true;

    public Resolver(List<String> roots, Blocklist bl, int timeoutMs) {
        this.roots = roots; this.blocklist = bl; this.timeoutMs = timeoutMs;
    }

    // =========================================================================
    //  PUBLIC ENTRY POINT
    // =========================================================================
    public Result resolve(String qname, int qtype) {
        qname = DnsMessage.norm(qname);
        if (blocklist.blocks(qname)) {
            Result r = new Result();
            r.blocked = true;
            if (qtype == RRType.A)         r.answers.add(new Record(qname, RRType.A, 1, 60, "0.0.0.0"));
            else if (qtype == RRType.AAAA) r.answers.add(new Record(qname, RRType.AAAA, 1, 60, "::"));
            else r.rcode = DnsMessage.RCODE_NXDOMAIN;
            return r;
        }
        Result r = new Result();
        resolveInto(qname, qtype, 0, r);

        // ---- DNSSEC: is this answer worth believing? ---------------------
        if (dnssec && validator != null && validator.enabled()
                && r.rcode == DnsMessage.RCODE_NOERROR && !r.answers.isEmpty()) {
            String memoKey = qname + "|" + qtype;
            DnsSec.Status st = dnssecMemo.get(memoKey);
            if (st == null) {
                st = validator.validate(qname, qtype);
                dnssecMemo.put(memoKey, st);
                for (String line : validator.log)
                    System.out.println("    " + c("90") + "dnssec  " + line + c("0"));
            }
            r.dnssec = st;
            if (st == DnsSec.Status.BOGUS) {           // never hand over data that failed to verify
                r.answers.clear();
                r.rcode = DnsMessage.RCODE_SERVFAIL;
            }
        }
        return r;
    }

    // =========================================================================
    //  ITERATIVE RESOLUTION ALGORITHM  (RFC 1034 s5.3.3)
    // =========================================================================
    private void resolveInto(String qname, int qtype, int depth, Result r) {
        if (depth > 12) { r.rcode = DnsMessage.RCODE_SERVFAIL; return; }

        // ---- step 1: answer from cache if possible -------------------------
        DnsCache.Entry e = cache.get(qname, qtype);
        if (e != null) {
            if (e.negative) { r.rcode = e.rcode; return; }
            r.answers.addAll(cache.getRecords(qname, qtype));
            return;
        }
        if (qtype != RRType.CNAME) {
            List<Record> cn = cache.getRecords(qname, RRType.CNAME);
            if (cn != null) {
                r.answers.addAll(cn);
                resolveInto(cn.get(0).data, qtype, depth + 1, r);
                return;
            }
        }

        // ---- step 2: start from the closest zone cut we already know -------
        NsSet ns = closestNameservers(qname);
        r.fromCache = false;

        for (int step = 0; step < 24; step++) {
            DnsMessage resp = null;
            for (String ip : ns.ips()) {
                resp = ask(ip, ns.zone(), qname, qtype, r.trail);
                if (resp != null) break;
            }
            if (resp == null) { r.rcode = DnsMessage.RCODE_SERVFAIL; return; }

            // ---- step 3a: name does not exist --------------------------------
            if (resp.rcode == DnsMessage.RCODE_NXDOMAIN) {
                Record soa = soaOf(resp);
                cache.putNegative(qname, qtype, DnsMessage.RCODE_NXDOMAIN, negTtl(soa));
                r.rcode = DnsMessage.RCODE_NXDOMAIN;
                if (soa != null) r.authority.add(soa);
                return;
            }
            if (resp.rcode != DnsMessage.RCODE_NOERROR) { r.rcode = DnsMessage.RCODE_SERVFAIL; return; }

            // ---- step 3b: an answer (possibly a CNAME chain) ----------------
            if (!resp.answers.isEmpty()) {
                cache.put(resp.answers);
                String cur = qname;
                for (int i = 0; i < 10; i++) {
                    List<Record> direct = pick(resp.answers, cur, qtype);
                    if (!direct.isEmpty()) { r.answers.addAll(direct); return; }
                    List<Record> c = pick(resp.answers, cur, RRType.CNAME);
                    if (c.isEmpty()) break;
                    r.answers.addAll(c);
                    cur = c.get(0).data;
                }
                if (!cur.equals(qname)) {               // chain left this zone: start over
                    resolveInto(cur, qtype, depth + 1, r);
                    return;
                }
            }

            // ---- step 3c: a referral to a closer zone -------------------------
            List<Record> nsRecs = new ArrayList<>();
            for (Record x : resp.authority) if (x.type == RRType.NS) nsRecs.add(x);
            if (!resp.aa && !nsRecs.isEmpty()) {
                String zone = nsRecs.get(0).name;
                if (!Zone.within(qname, zone) || zone.equals(ns.zone()) || !Zone.within(zone, ns.zone())) {
                    r.rcode = DnsMessage.RCODE_SERVFAIL;          // lame or upward referral
                    return;
                }
                cache.put(nsRecs);
                Set<String> targets = new HashSet<>();
                for (Record x : nsRecs) targets.add(x.data);

                // bailiwick rule: only trust glue the referring server is responsible for
                List<Record> glue = new ArrayList<>();
                for (Record x : resp.additional)
                    if (x.type == RRType.A && targets.contains(x.name) && Zone.within(x.name, ns.zone()))
                        glue.add(x);
                cache.put(glue);

                List<String> ips = new ArrayList<>();
                for (Record g : glue) ips.add(g.data);
                if (ips.isEmpty()) {                           // glue-less delegation
                    for (String t : targets) {
                        Result sub = new Result();
                        resolveInto(t, RRType.A, depth + 1, sub);
                        r.trail.addAll(sub.trail);
                        for (Record a : sub.answers) if (a.type == RRType.A) ips.add(a.data);
                        if (!ips.isEmpty()) break;
                    }
                }
                if (ips.isEmpty()) { r.rcode = DnsMessage.RCODE_SERVFAIL; return; }
                ns = new NsSet(zone, ips);
                continue;
            }

            // ---- step 3d: authoritative "no data of that type" ---------------
            Record soa = soaOf(resp);
            cache.putNegative(qname, qtype, DnsMessage.RCODE_NOERROR, negTtl(soa));
            if (soa != null) r.authority.add(soa);
            return;
        }
        r.rcode = DnsMessage.RCODE_SERVFAIL;
    }

    /**
     * Ask the authoritative servers directly and hand back the whole reply,
     * signatures included. The validator uses this: it needs the RRSIG, DS
     * and DNSKEY records as they came off the wire, not the stripped-down
     * answer the cache keeps for ordinary clients.
     */
    DnsMessage queryAuthoritative(String qname, int qtype) {
        // a DS record lives in the PARENT zone, so start the walk one level up
        NsSet ns = closestNameservers(qtype == RRType.DS ? Zone.parent(qname) : qname);
        for (int step = 0; step < 16; step++) {
            DnsMessage resp = null;
            for (String ip : ns.ips()) {
                resp = ask(ip, ns.zone(), qname, qtype, new ArrayList<>());
                if (resp != null) break;
            }
            if (resp == null) return null;
            if (resp.aa || resp.rcode != DnsMessage.RCODE_NOERROR) return resp;

            List<Record> nsRecs = new ArrayList<>();
            for (Record x : resp.authority) if (x.type == RRType.NS) nsRecs.add(x);
            if (nsRecs.isEmpty()) return resp;

            String zone = nsRecs.get(0).name;
            if (zone.equals(ns.zone())) return resp;             // no progress
            Set<String> targets = new HashSet<>();
            for (Record x : nsRecs) targets.add(x.data);
            List<String> ips = new ArrayList<>();
            for (Record x : resp.additional)
                if (x.type == RRType.A && targets.contains(x.name)) ips.add(x.data);
            if (ips.isEmpty())
                for (String t : targets) {
                    Result sub = new Result();
                    resolveInto(t, RRType.A, 1, sub);
                    for (Record a : sub.answers) if (a.type == RRType.A) ips.add(a.data);
                }
            if (ips.isEmpty()) return resp;
            ns = new NsSet(zone, ips);
        }
        return null;
    }

    private NsSet closestNameservers(String qname) {
        for (String n = qname; ; n = Zone.parent(n)) {
            List<Record> ns = cache.getRecords(n, RRType.NS);
            if (ns != null) {
                List<String> ips = new ArrayList<>();
                for (Record x : ns) {
                    List<Record> a = cache.getRecords(x.data, RRType.A);
                    if (a != null) for (Record y : a) ips.add(y.data);
                }
                if (!ips.isEmpty()) return new NsSet(n, ips);
            }
            if (n.equals(".")) break;
        }
        List<String> shuffled = new ArrayList<>(roots);
        Collections.shuffle(shuffled);
        return new NsSet(".", shuffled);
    }

    // =========================================================================
    //  ONE UPSTREAM EXCHANGE:  UDP, falling back to TCP if TC=1
    // =========================================================================
    private DnsMessage ask(String ip, String zone, String qname, int qtype, List<Hop> trail) {
        DnsMessage q = DnsMessage.query(qname, qtype);
        q.rd = false;                                   // iterative query
        q.id = rng.nextInt(65536);                      // unpredictable transaction ID
        if (dnssec) Edns.requestDnssec(q, Edns.DEFAULT_UDP_PAYLOAD);   // "send signatures too"
        byte[] wire = q.encode(dnssec ? Edns.MAX_UDP_PAYLOAD : 512);
        InetSocketAddress ep = Net.endpoint(ip);

        Hop h = new Hop();
        h.zone = zone; h.server = ip; h.proto = "UDP";
        long t0 = System.nanoTime();
        DnsMessage resp = null;
        upstream.incrementAndGet();

        // a fresh socket => random source port (anti cache-poisoning, cf. Kaminsky 2008)
        try (DatagramSocket s = new DatagramSocket()) {
            s.setSoTimeout(timeoutMs);
            byte[] buf = new byte[4096];
            outer:
            for (int attempt = 0; attempt < 2; attempt++) {
                s.send(new DatagramPacket(wire, wire.length, ep));
                long deadline = System.currentTimeMillis() + timeoutMs;
                while (System.currentTimeMillis() < deadline) {
                    try {
                        DatagramPacket p = new DatagramPacket(buf, buf.length);
                        s.receive(p);
                        DnsMessage m = DnsMessage.decode(p.getData(), p.getLength());
                        if (matches(q, m)) { resp = m; break outer; }
                        spoofDropped.incrementAndGet();  // wrong ID / question: discard
                    } catch (SocketTimeoutException te) { break; }
                }
            }
        } catch (Exception ex) { /* fall through */ }

        if (resp != null && resp.tc) {                  // truncated -> repeat over TCP
            tcpFallbacks.incrementAndGet();
            h.proto = "UDP>TCP";
            resp = askTcp(ep, q);
        }

        h.ms = (System.nanoTime() - t0) / 1e6;
        h.outcome = describe(resp);
        trail.add(h);
        return resp;
    }

    private DnsMessage askTcp(InetSocketAddress ep, DnsMessage q) {
        try (Socket s = new Socket()) {
            s.connect(ep, timeoutMs);
            s.setSoTimeout(timeoutMs);
            byte[] wire = q.encode(65535);
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            out.writeShort(wire.length); out.write(wire); out.flush();
            DataInputStream in = new DataInputStream(s.getInputStream());
            int len = in.readUnsignedShort();
            byte[] b = new byte[len];
            in.readFully(b);
            DnsMessage m = DnsMessage.decode(b, len);
            return matches(q, m) ? m : null;
        } catch (Exception e) { return null; }
    }

    private static boolean matches(DnsMessage q, DnsMessage r) {
        if (r == null || !r.qr || r.id != q.id || r.questions.isEmpty()) return false;
        DnsMessage.Question a = q.questions.get(0), b = r.questions.get(0);
        return a.name.equalsIgnoreCase(b.name) && a.type == b.type;
    }

    private static String describe(DnsMessage m) {
        if (m == null) return "TIMEOUT";
        if (m.rcode == DnsMessage.RCODE_NXDOMAIN) return "NXDOMAIN";
        if (m.rcode != 0) return m.rcodeName();
        if (!m.answers.isEmpty()) {
            Record last = m.answers.get(m.answers.size() - 1);
            return "ANSWER " + (last.type == RRType.CNAME ? "CNAME " : "") + shorten(last.data);
        }
        for (Record r : m.authority)
            if (r.type == RRType.NS) return "REFERRAL -> " + r.name;
        return "NODATA";
    }

    static String shorten(String s) { return s.length() > 40 ? s.substring(0, 37) + "..." : s; }

    private static List<Record> pick(List<Record> rs, String name, int type) {
        List<Record> out = new ArrayList<>();
        for (Record r : rs) if (r.name.equals(name) && (r.type == type || type == RRType.ANY)) out.add(r);
        return out;
    }

    private static Record soaOf(DnsMessage m) {
        for (Record r : m.authority) if (r.type == RRType.SOA) return r;
        return null;
    }

    private static long negTtl(Record soa) {
        if (soa == null) return 60;
        try { return Math.min(soa.ttl, Long.parseLong(soa.data.split("\\s+")[6])); }
        catch (Exception e) { return 60; }
    }

    // =========================================================================
    //  CLIENT-FACING SERVER  (UDP + TCP on the same port)
    // =========================================================================
    private final ExecutorService pool = Executors.newFixedThreadPool(64);

    public void serve(InetSocketAddress at) throws IOException {
        DatagramSocket udp = new DatagramSocket(at);
        udp.setReceiveBufferSize(1 << 20);
        ServerSocket tcp = new ServerSocket();
        tcp.setReuseAddress(true);
        tcp.bind(at);

        Thread t = new Thread(() -> {
            while (true) try {
                Socket c = tcp.accept();
                pool.submit(() -> serveTcp(c));
            } catch (IOException ignored) { }
        }, "resolver-tcp");
        t.setDaemon(true); t.start();

        byte[] buf = new byte[4096];
        while (true) {
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            udp.receive(p);
            byte[] req = Arrays.copyOf(p.getData(), p.getLength());
            SocketAddress from = p.getSocketAddress();
            pool.submit(() -> {
                byte[] out = answerClient(req, 512, from.toString().replace("/", ""), "udp");
                if (out != null) try { udp.send(new DatagramPacket(out, out.length, from)); }
                                 catch (IOException ignored) { }
            });
        }
    }

    private void serveTcp(Socket c) {
        try (c; DataInputStream in = new DataInputStream(c.getInputStream());
             DataOutputStream out = new DataOutputStream(c.getOutputStream())) {
            c.setSoTimeout(5000);
            while (true) {                                      // pipelined queries allowed
                int len = in.readUnsignedShort();
                byte[] req = new byte[len];
                in.readFully(req);
                byte[] resp = answerClient(req, 65535,
                        c.getRemoteSocketAddress().toString().replace("/", ""), "tcp");
                if (resp == null) return;
                out.writeShort(resp.length); out.write(resp); out.flush();
            }
        } catch (IOException ignored) { }
    }

    /** Build the reply to one client query, and log it. */
    public byte[] answerClient(byte[] req, int limit, String client, String proto) {
        DnsMessage q;
        try { q = DnsMessage.decode(req, req.length); } catch (Exception e) { return null; }
        DnsMessage resp = q.reply();
        resp.ra = true;
        if (q.questions.isEmpty() || q.opcode != 0) {
            resp.rcode = q.questions.isEmpty() ? DnsMessage.RCODE_FORMERR : DnsMessage.RCODE_NOTIMP;
            return resp.encode(limit);
        }
        DnsMessage.Question qq = q.questions.get(0);
        long t0 = System.nanoTime();
        Result r = resolve(qq.name, qq.type);
        double ms = (System.nanoTime() - t0) / 1e6;

        // ---- threat scoring ----------------------------------------------
        if (dga != null && dga.loaded) {
            r.threat = dga.score(qq.name);
            boolean looksGenerated = r.threat.value >= Dga.SUSPICIOUS;
            if (r.rcode == DnsMessage.RCODE_NXDOMAIN) {
                int n = burst.nxdomain(client, looksGenerated);
                if (burst.alarming(client) && n % 10 == 0)
                    System.out.println("  " + c("91") + "THREAT  " + Dga.Burst.host(client)
                            + " produced " + n
                            + " NXDOMAIN in the last " + (burst.window() / 1000) + "s, "
                            + burst.suspiciousCount(client) + " of them algorithmic-looking"
                            + "  -- consistent with a domain-generation algorithm" + c("0"));
            }
            if (looksGenerated && verbose)
                System.out.println("    " + c("33") + "threat  " + r.threat.label
                        + "  score " + Math.round(r.threat.value) + "/100 (" + r.threat.verdict
                        + ")  bigram " + String.format("%.2f", r.threat.bigram)
                        + "  entropy " + String.format("%.2f", r.threat.entropy) + c("0"));
        }

        resp.rcode = r.rcode;
        resp.answers.addAll(r.answers);
        resp.authority.addAll(r.authority);
        // AD = "authentic data": we checked the signatures ourselves, and they
        // held. RFC 4035 s3.2.3 - only claim it to a client that asked for
        // DNSSEC (DO or AD set); an old client would not know what it means.
        Edns clientEdns = Edns.of(q);
        resp.ad = (r.dnssec == DnsSec.Status.SECURE) && (clientEdns.dnssecOk || q.ad);
        Edns.respond(resp, clientEdns, dnssec);
        byte[] wire = resp.encode(limit);
        boolean truncated = (wire[2] & 0x02) != 0;

        stats.record(client, qq.name, RRType.name(qq.type), r, ms, proto, truncated);
        if (verbose) log(client, proto, qq, r, ms, truncated);
        return wire;
    }

    // ---- console trace ----------------------------------------------------------
    /** ANSI colours only where they render: VS Code terminal, Windows Terminal, Unix TTYs. */
    static final boolean COLOR = !"0".equals(System.getenv("ROOTTRAIL_COLOR")) &&
            (!System.getProperty("os.name").toLowerCase().contains("win")
             || "vscode".equals(System.getenv("TERM_PROGRAM")) || System.getenv("WT_SESSION") != null
             || System.getenv("TERM") != null || System.getenv("ConEmuANSI") != null);
    private static final String G = c("32"), Y = c("33"), R = c("31"), C = c("36"), D = c("2"), B = c("1"), X = c("0");
    static String c(String code) { return COLOR ? "\u001b[" + code + "m" : ""; }

    synchronized void log(String client, String proto, DnsMessage.Question q, Result r,
                                  double ms, boolean tc) {
        String ans = r.answers.isEmpty() ? "" : r.answers.get(r.answers.size() - 1).data;
        String rc  = switch (r.rcode) { case 0 -> "NOERROR"; case 3 -> "NXDOMAIN"; case 2 -> "SERVFAIL";
                                        default -> "RCODE" + r.rcode; };
        String src = r.blocked ? R + "BLOCKED" + X : r.fromCache ? G + "CACHE HIT" + X : Y + "RESOLVED" + X;
        System.out.printf("%s%s%s  %-22s %s%s%s %-5s%n", B, "query", X, client, C, q.name, X, RRType.name(q.type));
        for (int i = 0; i < r.trail.size(); i++) {
            Hop h = r.trail.get(i);
            System.out.printf("   %shop %d%s  %-12s %-15s %-7s %-36s %7.2f ms%n", D, i + 1, X,
                    h.zone.equals(".") ? "ROOT" : h.zone, h.server, h.proto, h.outcome, h.ms);
        }
        System.out.printf("   = %s%s%s  %s  %s  %.2f ms%s%n%n", B, rc, X,
                ans.isEmpty() ? "" : shorten(ans), src, ms,
                tc ? "   " + Y + "[TC=1 -> client retries over TCP]" + X : "");
    }

    // =========================================================================
    public static void main(String[] args) throws Exception {
        int port = 1053, dash = 8053, timeout = 1500;
        String bind = "127.0.0.1";
        boolean internet = false, quiet = false, nodnssec = false, notls = false;
        int dot = 8853, doh = 8443;         // 853/443 need root, so use high ports by default
        for (String a : args) {
            String[] kv = a.split("=", 2);
            switch (kv[0]) {
                case "--port"     -> port = Integer.parseInt(kv[1]);
                case "--bind"     -> bind = kv[1];
                case "--dashboard"-> dash = Integer.parseInt(kv[1]);
                case "--timeout"  -> timeout = Integer.parseInt(kv[1]);
                case "--internet" -> internet = true;
                case "--quiet"    -> quiet = true;
                case "--no-dnssec"-> nodnssec = true;
                case "--dot"      -> dot = Integer.parseInt(kv[1]);
                case "--doh"      -> doh = Integer.parseInt(kv[1]);
                case "--no-tls"   -> notls = true;
            }
        }
        List<String> roots;
        if (internet) { Net.mode = "internet"; roots = Arrays.asList(INTERNET_ROOTS); }
        else          { Net.loadModeFile();   roots = List.of("127.0.0.10"); }

        Blocklist bl = Blocklist.load(new File("blocklist.txt"));
        Resolver r = new Resolver(roots, bl, timeout);
        r.verbose = !quiet;

        Dga model = new Dga(new File("model/bigrams.txt"));
        if (model.loaded) r.dga = model;

        File anchorFile = new File("dnssec/root.anchor");
        if (!nodnssec && anchorFile.exists()) {
            r.validator = new Validator(r, anchorFile);
            r.dnssec = r.validator.enabled();
        }

        System.out.println();
        System.out.println("  ==============================================================");
        System.out.println("   RootTrail  :  recursive resolver");
        System.out.println("  ==============================================================");
        System.out.println("   listening      : " + bind + ":" + port + "  (UDP + TCP)");
        System.out.println("   root hints     : " + (internet ? "13 real Internet root servers" : "mini-internet root 127.0.0.10")
                + "   [mode " + Net.mode + "]");
        System.out.println("   blocklist      : " + bl.size() + " domains");
        System.out.println("   DNSSEC         : " + (r.dnssec
                ? "validating  (root trust anchor keytag " + r.validator.anchorTag() + ")"
                : "off" + (nodnssec ? " (--no-dnssec)" : " - no dnssec/root.anchor")));
        System.out.println("   EDNS(0)        : on, " + Edns.DEFAULT_UDP_PAYLOAD + "-byte UDP buffer");
        System.out.println("   threat scoring : " + (r.dga != null
                ? "on, flags names scoring >= " + (int) Dga.SUSPICIOUS
                  + "/100 and NXDOMAIN bursts >= " + r.burst.threshold() + "/min"
                : "off - model/bigrams.txt not found"));

        // ---- encrypted transports ----------------------------------------
        if (!notls && Crypto.ensureKeystore()) {
            try {
                r.encrypted = new Encrypted(r);
                r.encrypted.startDot(bind, dot);
                r.encrypted.startDoh(bind, doh);
                Crypto.exportPem(new File("dnssec/roottrail.pem"));
                System.out.println("   DNS-over-TLS   : " + bind + ":" + dot + "    (RFC 7858)");
                System.out.println("   DNS-over-HTTPS : https://" + bind + ":" + doh
                        + "/dns-query   (RFC 8484)");
                System.out.println("   TLS certificate: dnssec/roottrail.pem  (self-signed, pin it)");
            } catch (Exception e) {
                System.out.println("   encrypted      : not started (" + e.getMessage() + ")");
            }
        } else {
            System.out.println("   encrypted      : off"
                    + (notls ? " (--no-tls)" : " - keytool not available"));
        }
        if (dash > 0) {
            Dashboard.start(r, dash);
            System.out.println("   live dashboard : http://127.0.0.1:" + dash + "/");
        }
        System.out.println("  --------------------------------------------------------------");
        System.out.println();
        r.serve(new InetSocketAddress(InetAddress.getByName(bind), port));
    }
}
