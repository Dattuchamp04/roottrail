package roottrail;

import java.io.*;
import java.nio.file.*;
import java.util.*;

/**
 * An authoritative zone loaded from a BIND-style zone file, plus the
 * authoritative answering algorithm of RFC 1034 s4.3.2:
 *   1. name outside the zone            -> REFUSED
 *   2. name at/below a zone cut         -> REFERRAL (NS in authority + glue)
 *   3. name exists, type exists         -> ANSWER (AA bit set)
 *   4. name exists, only CNAME          -> CNAME, chased inside the zone
 *   5. name exists, type missing        -> NODATA  (NOERROR + SOA)
 *   6. name does not exist              -> NXDOMAIN (+ SOA for negative caching)
 */
public class Zone {

    public final String origin;
    private final Map<String, List<Record>> byName = new LinkedHashMap<>();
    private Record soa;

    public Zone(String origin) { this.origin = DnsMessage.norm(origin); }

    public void add(Record r) {
        byName.computeIfAbsent(r.name, k -> new ArrayList<>()).add(r);
        if (r.type == RRType.SOA && r.name.equals(origin)) soa = r;
    }

    public int size() { return byName.values().stream().mapToInt(List::size).sum(); }

    // =====================================================================
    public enum Kind { ANSWER, REFERRAL, NXDOMAIN, NODATA, REFUSED }

    public Kind resolve(DnsMessage.Question q, DnsMessage resp) {
        String qn = q.name;
        if (!within(qn, origin)) { resp.rcode = DnsMessage.RCODE_REFUSED; return Kind.REFUSED; }

        // ---- (2) look for a delegation between the qname and the zone apex
        for (String n = qn; !n.equals(origin); n = parent(n)) {
            List<Record> ns = typed(n, RRType.NS);
            if (!ns.isEmpty()) {
                resp.aa = false;
                resp.authority.addAll(ns);
                for (Record r : ns) addGlue(r.data, resp);
                return Kind.REFERRAL;
            }
            if (n.equals(".")) break;
        }

        resp.aa = true;
        List<Record> rs = byName.get(qn);

        // ---- (6) NXDOMAIN, unless qname is an empty non-terminal
        if (rs == null) {
            boolean ent = byName.keySet().stream().anyMatch(k -> k.endsWith("." + qn));
            if (soa != null) resp.authority.add(soa.withTtl(negTtl()));
            if (ent) return Kind.NODATA;
            resp.rcode = DnsMessage.RCODE_NXDOMAIN;
            return Kind.NXDOMAIN;
        }

        // ---- (3) direct answer
        List<Record> hit = (q.type == RRType.ANY) ? rs : typed(qn, q.type);
        if (!hit.isEmpty()) {
            resp.answers.addAll(hit);
            for (Record r : hit) {
                if (r.type == RRType.MX) addGlue(r.data.split("\\s+")[1], resp);
                if (r.type == RRType.NS) addGlue(r.data, resp);
            }
            return Kind.ANSWER;
        }

        // ---- (4) CNAME: return it, and chase the target while it stays in-zone
        List<Record> cn = typed(qn, RRType.CNAME);
        if (!cn.isEmpty()) {
            Record c = cn.get(0);
            resp.answers.add(c);
            for (int hops = 0; hops < 8; hops++) {
                String tgt = c.data;
                if (!within(tgt, origin)) break;                  // resolver will follow it
                List<Record> t = typed(tgt, q.type);
                if (!t.isEmpty()) { resp.answers.addAll(t); break; }
                List<Record> next = typed(tgt, RRType.CNAME);
                if (next.isEmpty()) break;
                c = next.get(0);
                resp.answers.add(c);
            }
            return Kind.ANSWER;
        }

        // ---- (5) NODATA
        if (soa != null) resp.authority.add(soa.withTtl(negTtl()));
        return Kind.NODATA;
    }

    private void addGlue(String host, DnsMessage resp) {
        host = DnsMessage.norm(host);
        if (!within(host, origin)) return;                        // only in-bailiwick glue
        for (Record a : typed(host, RRType.A))
            if (resp.additional.stream().noneMatch(x -> x.name.equals(a.name) && x.data.equals(a.data)))
                resp.additional.add(a);
    }

    private List<Record> typed(String n, int t) {
        List<Record> rs = byName.get(n), out = new ArrayList<>();
        if (rs != null) for (Record r : rs) if (r.type == t) out.add(r);
        return out;
    }

    /** RFC 2308: negative-cache TTL = min(SOA TTL, SOA MINIMUM). */
    private long negTtl() {
        if (soa == null) return 300;
        String[] p = soa.data.split("\\s+");
        return Math.min(soa.ttl, Long.parseLong(p[6]));
    }

    public static boolean within(String name, String zone) {
        return zone.equals(".") || name.equals(zone) || name.endsWith("." + zone);
    }

    public static String parent(String n) {
        if (n.equals(".")) return ".";
        int i = n.indexOf('.');
        String p = n.substring(i + 1);
        return p.isEmpty() ? "." : p;
    }

    // =====================================================================
    //  BIND-style zone file parser
    // =====================================================================
    public static Zone load(File f) throws IOException {
        String origin = ".";
        long defTtl = 3600;
        String last = null;
        Zone z = null;
        List<String> lines = Files.readAllLines(f.toPath());

        for (String raw : lines) {
            String line = stripComment(raw);
            if (line.isBlank()) continue;
            boolean continuation = Character.isWhitespace(raw.charAt(0));
            List<String> tok = tokenize(line);

            if (tok.get(0).equalsIgnoreCase("$ORIGIN")) {
                origin = DnsMessage.norm(tok.get(1)); z = new Zone(origin); continue;
            }
            if (tok.get(0).equalsIgnoreCase("$TTL")) { defTtl = Long.parseLong(tok.get(1)); continue; }
            if (z == null) z = new Zone(origin);

            int i = 0;
            String owner;
            if (continuation) owner = last;
            else { owner = absolute(tok.get(0), origin); i = 1; }
            last = owner;

            long ttl = defTtl;
            if (i < tok.size() && tok.get(i).matches("\\d+")) ttl = Long.parseLong(tok.get(i++));
            if (i < tok.size() && tok.get(i).equalsIgnoreCase("IN")) i++;
            if (i < tok.size() && tok.get(i).matches("\\d+")) ttl = Long.parseLong(tok.get(i++));

            int type = RRType.parse(tok.get(i++));
            List<String> rd = tok.subList(i, tok.size());
            String data = switch (type) {
                case RRType.NS, RRType.CNAME, RRType.PTR -> absolute(rd.get(0), origin);
                case RRType.MX  -> rd.get(0) + " " + absolute(rd.get(1), origin);
                case RRType.SOA -> absolute(rd.get(0), origin) + " " + absolute(rd.get(1), origin)
                                   + " " + String.join(" ", rd.subList(2, 7));
                case RRType.TXT -> String.join("", rd);
                default -> rd.get(0);
            };
            z.add(new Record(owner, type, 1, ttl, data));
        }
        return z;
    }

    private static String absolute(String n, String origin) {
        if (n.equals("@")) return origin;
        if (n.endsWith(".")) return n.toLowerCase();
        return (origin.equals(".") ? n + "." : n + "." + origin).toLowerCase();
    }

    private static String stripComment(String s) {
        boolean q = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') q = !q;
            else if (c == ';' && !q) return s.substring(0, i);
        }
        return s;
    }

    private static List<String> tokenize(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean q = false;
        for (char c : s.trim().toCharArray()) {
            if (c == '"') { q = !q; if (!q) { out.add(cur.toString()); cur.setLength(0); } continue; }
            if (Character.isWhitespace(c) && !q) {
                if (cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); }
            } else cur.append(c);
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }
}
