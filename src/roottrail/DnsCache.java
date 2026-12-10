package roottrail;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * TTL-aware resolver cache.
 *  - positive entries: an RRset keyed by (name, type); TTLs count down in real time
 *  - negative entries (RFC 2308): NXDOMAIN / NODATA remembered for the SOA minimum
 *  - bounded size with LRU-style eviction of the soonest-to-expire entries
 */
public class DnsCache {

    public static class Entry {
        final List<Record> rrset;   // empty for negative entries
        final int  rcode;           // NOERROR, or NXDOMAIN for negative
        final boolean negative;
        final long expiresAt, insertedAt;
        volatile long hits;
        Entry(List<Record> rr, int rc, boolean neg, long ttlSec) {
            rrset = rr; rcode = rc; negative = neg;
            insertedAt = System.currentTimeMillis();
            expiresAt  = insertedAt + ttlSec * 1000;
        }
        long remaining() { return Math.max(0, (expiresAt - System.currentTimeMillis()) / 1000); }
        boolean expired() { return System.currentTimeMillis() >= expiresAt; }
    }

    private final Map<String, Entry> map = new ConcurrentHashMap<>();
    private final int capacity;
    public long evictions = 0, expirations = 0;

    public DnsCache(int capacity) { this.capacity = capacity; }

    private static String key(String name, int type) { return name + "|" + RRType.name(type); }

    /** Group records by (name,type) and cache each RRset with its minimum TTL. */
    public void put(List<Record> rs) {
        Map<String, List<Record>> groups = new LinkedHashMap<>();
        for (Record r : rs) groups.computeIfAbsent(key(r.name, r.type), k -> new ArrayList<>()).add(r);
        for (var g : groups.entrySet()) {
            long ttl = g.getValue().stream().mapToLong(r -> r.ttl).min().orElse(0);
            if (ttl <= 0) continue;
            evictIfFull();
            map.put(g.getKey(), new Entry(g.getValue(), DnsMessage.RCODE_NOERROR, false, ttl));
        }
    }

    public void putNegative(String name, int type, int rcode, long ttl) {
        evictIfFull();
        // NXDOMAIN applies to every type at that name; NODATA only to the one type
        String k = (rcode == DnsMessage.RCODE_NXDOMAIN) ? name + "|*NX*" : key(name, type);
        map.put(k, new Entry(List.of(), rcode, true, Math.max(1, ttl)));
    }

    /** @return the cached RRset with TTLs rewritten to the time remaining, or null. */
    public Entry get(String name, int type) {
        Entry nx = live(name + "|*NX*");
        if (nx != null) return nx;
        return live(key(name, type));
    }

    public List<Record> getRecords(String name, int type) {
        Entry e = live(key(name, type));
        if (e == null || e.negative) return null;
        long rem = e.remaining();
        List<Record> out = new ArrayList<>();
        for (Record r : e.rrset) out.add(r.withTtl(rem));
        return out;
    }

    private Entry live(String k) {
        Entry e = map.get(k);
        if (e == null) return null;
        if (e.expired()) { map.remove(k); expirations++; return null; }
        e.hits++;
        return e;
    }

    private void evictIfFull() {
        if (map.size() < capacity) return;
        map.entrySet().stream()
           .min(Comparator.comparingLong(en -> en.getValue().expiresAt))
           .ifPresent(en -> { map.remove(en.getKey()); evictions++; });
    }

    public int size() { map.entrySet().removeIf(e -> e.getValue().expired()); return map.size(); }

    public void flush() { map.clear(); }

    /** Snapshot for the dashboard. */
    public List<Map<String, Object>> snapshot() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (var en : map.entrySet()) {
            Entry e = en.getValue();
            if (e.expired()) continue;
            String[] k = en.getKey().split("\\|");
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", k[0]);
            m.put("type", k[1].equals("*NX*") ? "ANY" : k[1]);
            m.put("ttl", e.remaining());
            m.put("hits", e.hits);
            m.put("negative", e.negative);
            m.put("value", e.negative ? (e.rcode == 3 ? "NXDOMAIN" : "NODATA")
                    : String.join(", ", e.rrset.stream().map(r -> r.data).toList()));
            out.add(m);
        }
        out.sort(Comparator.comparing(m -> (String) m.get("name")));
        return out;
    }
}
