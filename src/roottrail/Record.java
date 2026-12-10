package roottrail;

/** One resource record: owner name, type, class, TTL and RDATA (presentation form). */
public class Record {
    public final String name;
    public final int    type, clazz;
    public final long   ttl;
    public final String data;

    public Record(String name, int type, int clazz, long ttl, String data) {
        this.name = DnsMessage.norm(name);
        this.type = type; this.clazz = clazz; this.ttl = ttl;
        this.data = (type == RRType.NS || type == RRType.CNAME || type == RRType.PTR)
                ? DnsMessage.norm(data) : data;
    }

    public Record withTtl(long t) { return new Record(name, type, clazz, t, data); }

    @Override public String toString() {
        String d = (type == RRType.TXT) ? "\"" + data + "\"" : data;
        return String.format("%-28s %6d  IN  %-5s %s", name, ttl, RRType.name(type), d);
    }
}
