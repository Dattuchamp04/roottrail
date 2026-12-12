package roottrail;

import java.util.List;

/**
 * EDNS(0) - Extension Mechanisms for DNS (RFC 6891).
 *
 * The 1987 header has no spare bits left and caps a UDP reply at 512 bytes.
 * EDNS(0) works around both without changing the header, by adding a
 * pseudo-record of type OPT (41) to the additional section. It is not a real
 * record - nothing owns it and it is never cached - the fields are simply
 * reused to carry extra information:
 *
 *   owner name  .            (root, always)
 *   CLASS       the largest UDP reply the sender can reassemble
 *   TTL         extended rcode (8) | version (8) | DO flag | reserved (15)
 *
 * The DO ("DNSSEC OK") bit is how a client says it wants signatures. Without
 * it a server leaves RRSIG and DNSKEY out, so ordinary clients are unaffected.
 */
public final class Edns {

    public static final int DEFAULT_UDP_PAYLOAD = 1232;   // the usual safe size today
    public static final int MAX_UDP_PAYLOAD     = 4096;
    private static final long DO_BIT = 0x8000L;           // top bit of the 32-bit TTL field

    public final boolean present;
    public final int  udpPayloadSize;
    public final boolean dnssecOk;
    public final int  version;

    private Edns(boolean present, int size, boolean dnssecOk, int version) {
        this.present = present;
        this.udpPayloadSize = size;
        this.dnssecOk = dnssecOk;
        this.version = version;
    }

    public static final Edns ABSENT = new Edns(false, 512, false, 0);

    /** Find the OPT record in a message, if the sender included one. */
    public static Edns of(DnsMessage m) {
        for (Record r : m.additional) {
            if (r.type != RRType.OPT) continue;
            boolean dob = (r.ttl & DO_BIT) != 0;
            int ver = (int) ((r.ttl >> 16) & 0xFF);
            int size = Math.max(512, Math.min(MAX_UDP_PAYLOAD, r.clazz));
            return new Edns(true, size, dob, ver);
        }
        return ABSENT;
    }

    /** Build the OPT record to put in a reply. */
    public static Record record(int udpPayloadSize, boolean dnssecOk) {
        long ttl = dnssecOk ? DO_BIT : 0L;                 // version 0, rcode extension 0
        return new Record(".", RRType.OPT, udpPayloadSize, ttl, "");
    }

    /** Add our OPT record to a reply, but only if the client used EDNS itself. */
    public static void respond(DnsMessage resp, Edns query, boolean weSupportDnssec) {
        if (!query.present) return;
        resp.additional.removeIf(r -> r.type == RRType.OPT);
        resp.additional.add(record(DEFAULT_UDP_PAYLOAD, query.dnssecOk && weSupportDnssec));
    }

    /**
     * How many bytes this reply may occupy on UDP: the client's advertised
     * buffer when it used EDNS(0), otherwise the historical 512.
     */
    public static int replyLimit(Edns query) {
        return query.present ? query.udpPayloadSize : 512;
    }

    /** Strip DNSSEC records from a reply, for a client that did not ask for them. */
    public static void stripDnssec(DnsMessage m) {
        m.answers.removeIf(Edns::isDnssec);
        m.authority.removeIf(Edns::isDnssec);
        m.additional.removeIf(Edns::isDnssec);
    }

    private static boolean isDnssec(Record r) {
        return r.type == RRType.RRSIG || r.type == RRType.DNSKEY || r.type == RRType.NSEC;
    }

    /** A query carrying an OPT record with the DO bit set. */
    public static void requestDnssec(DnsMessage q, int payloadSize) {
        q.additional.removeIf(r -> r.type == RRType.OPT);
        q.additional.add(record(payloadSize, true));
    }
}
