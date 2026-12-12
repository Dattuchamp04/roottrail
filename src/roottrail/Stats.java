package roottrail;

import java.util.*;

/** Live counters and recent-query history for the console and dashboard. */
public class Stats {
    public final long startedAt = System.currentTimeMillis();
    public long total, hits, misses, blocked, nxdomain, servfail, truncatedToClient;
    public final Map<String, Long> byProto = new LinkedHashMap<>();   // udp / tcp / dot / doh
    public long dnssecSecure, dnssecBogus, flagged;
    private double coldSum, warmSum; private long coldN, warmN;
    private final Deque<Double> coldWin = new ArrayDeque<>(), warmWin = new ArrayDeque<>();
    private final Deque<Map<String, Object>> recent = new ArrayDeque<>();
    private final Map<String, Long> top = new HashMap<>();
    private final long[] perSecond = new long[60];
    private long lastSecond = System.currentTimeMillis() / 1000;

    public synchronized void record(String client, String name, String type, Resolver.Result r,
                                    double ms, String proto, boolean truncated) {
        total++;
        tick();
        perSecond[(int) (lastSecond % 60)]++;
        if (r.blocked) blocked++;
        else if (r.fromCache) { hits++; warmSum += ms; warmN++; push(warmWin, ms); }
        else { misses++; coldSum += ms; coldN++; push(coldWin, ms); }
        if (r.rcode == 3) nxdomain++;
        if (r.rcode == 2) servfail++;
        if (truncated) truncatedToClient++;
        byProto.merge(proto, 1L, Long::sum);
        if (r.dnssec == DnsSec.Status.SECURE) dnssecSecure++;
        else if (r.dnssec == DnsSec.Status.BOGUS) dnssecBogus++;
        top.merge(name, 1L, Long::sum);

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("t", System.currentTimeMillis());
        m.put("client", client); m.put("proto", proto);
        m.put("name", name); m.put("type", type);
        m.put("rcode", r.rcode == 0 ? "NOERROR" : r.rcode == 3 ? "NXDOMAIN" : r.rcode == 2 ? "SERVFAIL" : "RCODE" + r.rcode);
        m.put("dnssec", r.dnssec.name());
        if (r.threat != null) { m.put("threat", r.threat.json()); if (r.threat.value >= Dga.SUSPICIOUS) flagged++; }
        m.put("answer", r.answers.isEmpty() ? "" : Resolver.shorten(r.answers.get(r.answers.size() - 1).data));
        m.put("ms", Math.round(ms * 1000) / 1000.0);
        m.put("source", r.blocked ? "BLOCKED" : r.fromCache ? "CACHE" : "RESOLVED");
        m.put("hops", r.trail.size());
        List<Object> tr = new ArrayList<>();
        for (Resolver.Hop h : r.trail) tr.add(h.json());
        m.put("trail", tr);
        List<Object> ans = new ArrayList<>();
        for (Record x : r.answers) ans.add(Map.of("name", x.name, "type", RRType.name(x.type),
                "ttl", x.ttl, "data", x.data));
        m.put("answers", ans);
        m.put("tc", truncated);
        recent.addFirst(m);
        while (recent.size() > 40) recent.removeLast();
    }

    private static void push(Deque<Double> d, double v) { d.addLast(v); if (d.size() > 2000) d.removeFirst(); }

    private void tick() {
        long now = System.currentTimeMillis() / 1000;
        while (lastSecond < now) { lastSecond++; perSecond[(int) (lastSecond % 60)] = 0; }
    }

    public synchronized double avgCold() { return coldN == 0 ? 0 : coldSum / coldN; }
    public synchronized double avgWarm() { return warmN == 0 ? 0 : warmSum / warmN; }

    public synchronized Map<String, Object> snapshot() {
        tick();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("uptimeSec", (System.currentTimeMillis() - startedAt) / 1000);
        m.put("total", total); m.put("hits", hits); m.put("misses", misses);
        m.put("blocked", blocked); m.put("nxdomain", nxdomain); m.put("servfail", servfail);
        m.put("truncated", truncatedToClient);
        m.put("byProto", new LinkedHashMap<>(byProto));
        m.put("dnssecSecure", dnssecSecure);
        m.put("dnssecBogus", dnssecBogus);
        m.put("threatFlagged", flagged);
        long answered = hits + misses;
        m.put("hitRatio", answered == 0 ? 0 : Math.round(1000.0 * hits / answered) / 10.0);
        m.put("avgColdMs", Math.round(avgCold() * 1000) / 1000.0);
        m.put("avgWarmMs", Math.round(avgWarm() * 1000) / 1000.0);
        m.put("p95ColdMs", pct(coldWin, 95)); m.put("p95WarmMs", pct(warmWin, 95));
        List<Long> series = new ArrayList<>();
        for (int i = 59; i >= 0; i--) series.add(perSecond[(int) ((lastSecond - i) % 60 + 60) % 60]);
        m.put("qpsSeries", series);
        m.put("recent", new ArrayList<>(recent));
        List<Map<String, Object>> t = new ArrayList<>();
        top.entrySet().stream().sorted((a, b) -> Long.compare(b.getValue(), a.getValue())).limit(8)
           .forEach(e -> t.add(Map.of("name", e.getKey(), "count", e.getValue())));
        m.put("top", t);
        return m;
    }

    private static double pct(Deque<Double> d, int p) {
        if (d.isEmpty()) return 0;
        List<Double> s = new ArrayList<>(d); Collections.sort(s);
        return Math.round(s.get(Math.min(s.size() - 1, (int) Math.ceil(p / 100.0 * s.size()) - 1)) * 1000) / 1000.0;
    }
}
