package roottrail;

import java.io.*;
import java.net.*;
import java.net.http.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/**
 * Measurement harness used for Chapter 4 (Results).
 *  Experiment 1 : cold (full iterative walk) vs warm (cache) latency per query type
 *  Experiment 2 : throughput and latency percentiles under concurrent load
 */
public class Bench {

    static final InetSocketAddress RES = new InetSocketAddress("127.0.0.1", 1053);
    static final HttpClient http = HttpClient.newHttpClient();

    static final String[][] CASES = {
        {"www.bnmit.in",        "A",    "plain A record, 3 levels"},
        {"www.bnmit.in",        "AAAA", "IPv6 address"},
        {"bnmit.in",            "MX",   "mail exchangers (+glue)"},
        {"portal.bnmit.in",     "A",    "2-hop CNAME chain in-zone"},
        {"library.bnmit.in",    "A",    "cross-zone CNAME -> .com"},
        {"exam.vtu.ac.in",      "A",    "4-level delegation + CNAME"},
        {"www.example.com",     "A",    "CNAME to apex"},
        {"bigtxt.bnmit.in",     "TXT",  "> 512 B: truncation -> TCP"},
        {"nosuchhost.bnmit.in", "A",    "non-existent name"},
        {"ads.example.com",     "A",    "blocklisted domain"},
    };

    public static void main(String[] a) throws Exception {
        int reps = a.length > 0 ? Integer.parseInt(a[0]) : 5;
        new File("lab").mkdirs();
        boolean wan = Arrays.asList(a).contains("--wan");
        if (Arrays.asList(a).contains("--transports")) { transports(reps); return; }
        coldWarm(reps, wan ? "lab/bench_coldwarm_wan.csv" : "lab/bench_coldwarm.csv", wan ? 2 : 25);
        if (!wan) load();
    }

    // ------------------------------------------------------------------------
    /**
     * EXPERIMENT 5 - what the four transports cost.
     *
     * Measured warm, inside one JVM, so the figures are the transport's own
     * cost and not the JVM's TLS class loading. For DoT and DoH the first
     * query of a connection also pays for the handshake; the numbers below
     * separate that out, because a real client keeps the session open.
     */
    static void transports(int reps) throws Exception {
        System.out.println();
        System.out.println("EXPERIMENT 5 - transport cost (cached answers, median of " + reps + " runs)");
        System.out.println("-".repeat(96));
        System.out.printf("  %-26s %12s %12s %12s   %s%n",
                "transport", "median ms", "min ms", "max ms", "note");
        System.out.println("-".repeat(96));

        String name = "www.bnmit.in";
        DnsMessage q = DnsMessage.query(name, RRType.A);
        q.rd = true;
        byte[] wire = q.encode(512);

        for (int w = 0; w < 20; w++) {                      // warm every code path first
            DnsClient.query(RES, name, RRType.A, true, false, 4000);
            DnsClient.query(RES, name, RRType.A, true, true, 4000);
            try { Secure.overTls("127.0.0.1", 8853, wire); } catch (Exception ignored) {}
            try { Secure.overHttps("127.0.0.1", 8443, wire); } catch (Exception ignored) {}
        }

        StringBuilder csv = new StringBuilder("transport,median_ms,min_ms,max_ms,note\n");
        row(csv, "UDP (RFC 1035)", reps, "plain text, one datagram",
                () -> DnsClient.query(RES, name, RRType.A, true, false, 4000).ms);
        row(csv, "TCP (RFC 7766)", reps, "plain text, connection per query",
                () -> DnsClient.query(RES, name, RRType.A, true, true, 4000).ms);
        row(csv, "DoT new session", reps, "TLS 1.3 handshake + query",
                () -> { long t = System.nanoTime();
                        Secure.overTls("127.0.0.1", 8853, wire);
                        return (System.nanoTime() - t) / 1e6; });
        row(csv, "DoH new connection", reps, "TLS 1.3 handshake + HTTPS POST",
                () -> { long t = System.nanoTime();
                        Secure.overHttps("127.0.0.1", 8443, wire);
                        return (System.nanoTime() - t) / 1e6; });
        row(csv, "DoT reused session", reps, "query only, session already open",
                () -> dotReused(wire));

        System.out.println("-".repeat(96));
        java.nio.file.Files.write(java.nio.file.Paths.get("lab/bench_transports.csv"), csv.toString().getBytes());
        System.out.println("  written: lab/bench_transports.csv");
        System.out.println();
    }

    /** Keep one DoT session open and time a single query on it. */
    private static javax.net.ssl.SSLSocket dotSession;
    private static double dotReused(byte[] wire) throws Exception {
        if (dotSession == null || dotSession.isClosed()) {
            var f = Crypto.clientContext().getSocketFactory();
            dotSession = (javax.net.ssl.SSLSocket) f.createSocket("127.0.0.1", 8853);
            dotSession.setSoTimeout(5000);
            dotSession.setTcpNoDelay(true);
            dotSession.startHandshake();
        }
        var out = new java.io.DataOutputStream(dotSession.getOutputStream());
        var in  = new java.io.DataInputStream(dotSession.getInputStream());
        long t = System.nanoTime();
        out.writeShort(wire.length); out.write(wire); out.flush();
        byte[] back = new byte[in.readUnsignedShort()];
        in.readFully(back);
        return (System.nanoTime() - t) / 1e6;
    }

    interface Timed { double run() throws Exception; }

    private static void row(StringBuilder csv, String label, int reps, String note, Timed t)
            throws Exception {
        double[] v = new double[reps];
        for (int i = 0; i < reps; i++) v[i] = t.run();
        double[] sorted = v.clone();
        Arrays.sort(sorted);
        double med = sorted[reps / 2], lo = sorted[0], hi = sorted[reps - 1];
        System.out.printf("  %-26s %12.3f %12.3f %12.3f   %s%n", label, med, lo, hi, note);
        csv.append(String.format("%s,%.3f,%.3f,%.3f,%s%n", label, med, lo, hi, note));
    }

    // ------------------------------------------------------------------------
    static void coldWarm(int reps, String csvPath, int warmups) throws Exception {
        // JIT warm-up so the first measured run is not paying class-loading costs
        for (int w = 0; w < warmups; w++)
            for (String[] c : CASES) { flush(); DnsClient.query(RES, c[0], RRType.parse(c[1]), true, false, 4000);
                                       DnsClient.query(RES, c[0], RRType.parse(c[1]), true, false, 4000); }

        System.out.println();
        System.out.println("EXPERIMENT 1 - cold vs. cached resolution latency (median of " + reps + " runs)");
        System.out.println("   server ms = time inside the resolver;  client ms = full round trip seen by the client");
        System.out.println("-".repeat(132));
        System.out.printf("%-21s %-5s %-29s %-8s %4s %10s %10s %8s %10s %10s  %s%n",
                "query", "type", "scenario", "rcode", "hops", "cold srv", "cache srv", "speedup", "cold cli", "cache cli", "transport");
        System.out.println("-".repeat(132));
        try (PrintWriter csv = new PrintWriter(new FileWriter(csvPath))) {
            csv.println("name,type,scenario,rcode,hops,cold_srv_ms,warm_srv_ms,speedup,cold_cli_ms,warm_cli_ms,transport,answer");
            for (String[] c : CASES) {
                int t = RRType.parse(c[1]);
                List<Double> cs = new ArrayList<>(), ws = new ArrayList<>(), cc = new ArrayList<>(), wc = new ArrayList<>();
                int hops = 0; String rcode = "", tr = "", ans = "";
                for (int i = 0; i < reps; i++) {
                    flush();
                    DnsClient.Reply r1 = DnsClient.query(RES, c[0], t, true, false, 4000);
                    double[] h1 = serverSide(c[0], true);
                    DnsClient.Reply r2 = DnsClient.query(RES, c[0], t, true, false, 4000);
                    double[] h2 = serverSide(c[0], false);
                    cc.add(r1.ms); wc.add(r2.ms); cs.add(h1[1]); ws.add(h2[1]);
                    hops = (int) h1[0];
                    rcode = r1.msg.rcodeName();
                    tr = r1.viaTcp ? "UDP>TCP" : "UDP";
                    ans = r1.msg.answers.isEmpty() ? "" : Resolver.shorten(r1.msg.answers.get(r1.msg.answers.size() - 1).data);
                }
                double a = median(cs), b = median(ws);
                System.out.printf("%-21s %-5s %-29s %-8s %4d %10.3f %10.3f %7.0fx %10.3f %10.3f  %s%n",
                        c[0], c[1], c[2], rcode, hops, a, b, a / b, median(cc), median(wc), tr);
                csv.printf("%s,%s,%s,%s,%d,%.4f,%.4f,%.2f,%.4f,%.4f,%s,%s%n", c[0], c[1], c[2], rcode, hops,
                        a, b, a / b, median(cc), median(wc), tr, ans.replace(",", ";"));
            }
        }
        System.out.println("-".repeat(132));
    }

    /** From the dashboard: [hops, server-ms] of the most expensive recent entry for this name
     *  (a TCP retry appears as a second, cached entry -- we want the original UDP resolution). */
    static double[] serverSide(String name, boolean cold) throws Exception {
        String all = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:8053/api/stats")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        int a = all.indexOf("\"recent\":"), b = all.indexOf("\"top\":");
        String js = all.substring(a, b > a ? b : all.length());
        String key = "\"name\":\"" + DnsMessage.norm(name) + "\"";
        double bestHops = -1, bestMs = 0; int from = 0;
        for (int seen = 0; seen < 2; seen++) {
            int i = js.indexOf(key, from);
            if (i < 0) break;
            double ms = num(js, "\"ms\":", i), hops = num(js, "\"hops\":", i);
            if (!cold) return new double[]{Math.max(0, hops), ms};      // newest entry
            if (hops > bestHops) { bestHops = hops; bestMs = ms; }
            from = i + 1;
        }
        return new double[]{Math.max(0, bestHops), bestMs};
    }

    static double num(String js, String key, int from) {
        int i = js.indexOf(key, from) + key.length(), k = i;
        while (k < js.length() && "0123456789.".indexOf(js.charAt(k)) >= 0) k++;
        return Double.parseDouble(js.substring(i, k));
    }

    // ------------------------------------------------------------------------
    static void load() throws Exception {
        String[] names = {"www.bnmit.in", "bnmit.in", "cse.bnmit.in", "portal.bnmit.in", "mail.bnmit.in",
                          "exam.vtu.ac.in", "www.vtu.ac.in", "www.example.com", "cdn.example.com", "library.bnmit.in"};
        for (String n : names) DnsClient.query(RES, n, RRType.A, true, false, 4000);   // warm the cache

        System.out.println();
        System.out.println("EXPERIMENT 2 - concurrent load on a warm cache (UDP, 10 distinct names)");
        System.out.println("-".repeat(86));
        System.out.printf("%-8s %10s %10s %12s %10s %10s %10s %8s%n",
                "clients", "queries", "seconds", "queries/s", "p50 ms", "p95 ms", "p99 ms", "errors");
        System.out.println("-".repeat(86));
        try (PrintWriter csv = new PrintWriter(new FileWriter("lab/bench_load.csv"))) {
            csv.println("clients,queries,seconds,qps,p50_ms,p95_ms,p99_ms,errors");
            for (int clients : new int[]{1, 2, 4, 8, 16, 32, 64}) {
                int perClient = 4000 / clients + 200;
                ExecutorService ex = Executors.newFixedThreadPool(clients);
                List<Double> lat = Collections.synchronizedList(new ArrayList<>());
                AtomicInteger errors = new AtomicInteger();
                long t0 = System.nanoTime();
                List<Future<?>> fs = new ArrayList<>();
                for (int c = 0; c < clients; c++) {
                    final int seed = c;
                    fs.add(ex.submit(() -> {
                        for (int i = 0; i < perClient; i++) {
                            try {
                                DnsClient.Reply r = DnsClient.query(RES, names[(i + seed) % names.length],
                                        RRType.A, true, false, 2000);
                                lat.add(r.ms);
                            } catch (Exception e) { errors.incrementAndGet(); }
                        }
                    }));
                }
                for (Future<?> f : fs) f.get();
                double sec = (System.nanoTime() - t0) / 1e9;
                ex.shutdown();
                List<Double> s = new ArrayList<>(lat); Collections.sort(s);
                int n = s.size();
                double qps = n / sec;
                System.out.printf("%-8d %10d %10.2f %12.0f %10.3f %10.3f %10.3f %8d%n",
                        clients, n, sec, qps, p(s, 50), p(s, 95), p(s, 99), errors.get());
                csv.printf("%d,%d,%.3f,%.1f,%.4f,%.4f,%.4f,%d%n", clients, n, sec, qps, p(s, 50), p(s, 95), p(s, 99), errors.get());
            }
        }
        System.out.println("-".repeat(86));
    }

    static double p(List<Double> s, int pct) {
        if (s.isEmpty()) return 0;
        return s.get(Math.min(s.size() - 1, (int) Math.ceil(pct / 100.0 * s.size()) - 1));
    }
    static double median(List<Double> v) { List<Double> s = new ArrayList<>(v); Collections.sort(s); return s.get(s.size() / 2); }

    static void flush() throws Exception {
        http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:8053/api/flush"))
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.discarding());
    }

    static int unusedLastHops() throws Exception {
        String js = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:8053/api/stats")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        int i = js.indexOf("\"hops\":");
        if (i < 0) return 0;
        int j = i + 7, k = j;
        while (k < js.length() && Character.isDigit(js.charAt(k))) k++;
        return Integer.parseInt(js.substring(j, k));
    }
}
