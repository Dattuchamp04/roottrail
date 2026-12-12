package roottrail;

import java.nio.ByteBuffer;
import java.util.*;

/**
 * RFC 1035 DNS message codec, including domain-name compression pointers.
 * This is the real wire format, so standard tools such as dig, nslookup and
 * the operating-system stub resolver interoperate with RootTrail unmodified.
 *
 *   +---------------------+
 *   |        Header       |  12 bytes: ID, flags, QD/AN/NS/AR counts
 *   +---------------------+
 *   |       Question      |  QNAME, QTYPE, QCLASS
 *   +---------------------+
 *   |        Answer       |  resource records
 *   +---------------------+
 *   |      Authority      |  NS records (delegation / referral)
 *   +---------------------+
 *   |      Additional     |  glue A records
 *   +---------------------+
 */
public class DnsMessage {

    // ---- opcode / rcode -------------------------------------------------
    public static final int RCODE_NOERROR = 0, RCODE_FORMERR = 1, RCODE_SERVFAIL = 2,
                            RCODE_NXDOMAIN = 3, RCODE_NOTIMP = 4, RCODE_REFUSED = 5;

    public int     id;
    public boolean qr, aa, tc, rd, ra;
    public boolean ad, cd;        // DNSSEC: authentic data / checking disabled (RFC 4035 s3.1.6)
    public int     opcode = 0, rcode = 0;

    public final List<Question> questions  = new ArrayList<>();
    public final List<Record>   answers    = new ArrayList<>();
    public final List<Record>   authority  = new ArrayList<>();
    public final List<Record>   additional = new ArrayList<>();

    public static class Question {
        public String name; public int type, clazz;
        public Question(String n, int t, int c) { name = n; type = t; clazz = c; }
        @Override public String toString() { return name + " " + RRType.name(type); }
    }

    // =====================================================================
    //  DECODE
    // =====================================================================
    public static DnsMessage decode(byte[] data, int len) {
        ByteBuffer b = ByteBuffer.wrap(data, 0, len);
        DnsMessage m = new DnsMessage();
        m.id = b.getShort() & 0xFFFF;
        int f = b.getShort() & 0xFFFF;
        m.qr     = (f & 0x8000) != 0;
        m.opcode = (f >> 11) & 0xF;
        m.aa     = (f & 0x0400) != 0;
        m.ad     = (f & 0x0020) != 0;
        m.cd     = (f & 0x0010) != 0;
        m.tc     = (f & 0x0200) != 0;
        m.rd     = (f & 0x0100) != 0;
        m.ra     = (f & 0x0080) != 0;
        m.rcode  =  f & 0xF;
        int qd = b.getShort() & 0xFFFF, an = b.getShort() & 0xFFFF;
        int ns = b.getShort() & 0xFFFF, ar = b.getShort() & 0xFFFF;

        for (int i = 0; i < qd; i++) {
            String n = readName(b, data);
            m.questions.add(new Question(n, b.getShort() & 0xFFFF, b.getShort() & 0xFFFF));
        }
        for (int i = 0; i < an; i++) m.answers.add(readRR(b, data));
        for (int i = 0; i < ns; i++) m.authority.add(readRR(b, data));
        for (int i = 0; i < ar; i++) m.additional.add(readRR(b, data));
        return m;
    }

    private static Record readRR(ByteBuffer b, byte[] raw) {
        String name = readName(b, raw);
        int type = b.getShort() & 0xFFFF;
        int cls  = b.getShort() & 0xFFFF;
        long ttl = b.getInt() & 0xFFFFFFFFL;
        int  rdl = b.getShort() & 0xFFFF;
        int  end = b.position() + rdl;
        String data = RRType.readRdata(type, b, raw, rdl);
        b.position(end);
        return new Record(name, type, cls, ttl, data);
    }

    /** Reads a domain name, transparently following 0xC0 compression pointers. */
    static String readName(ByteBuffer b, byte[] raw) {
        StringBuilder sb = new StringBuilder();
        int jumps = 0, saved = -1;
        while (true) {
            int len = b.get() & 0xFF;
            if (len == 0) break;
            if ((len & 0xC0) == 0xC0) {                       // compression pointer
                int ptr = ((len & 0x3F) << 8) | (b.get() & 0xFF);
                if (saved < 0) saved = b.position();
                if (++jumps > 20) break;                      // loop guard
                b.position(ptr);
                continue;
            }
            byte[] lbl = new byte[len];
            b.get(lbl);
            sb.append(new String(lbl, java.nio.charset.StandardCharsets.US_ASCII)).append('.');
        }
        if (saved >= 0) b.position(saved);
        return sb.length() == 0 ? "." : sb.toString().toLowerCase();
    }

    // =====================================================================
    //  ENCODE
    // =====================================================================
    public byte[] encode(int maxLen) {
        ByteBuffer b = ByteBuffer.allocate(65535 + 4096);
        Map<String, Integer> comp = new HashMap<>();
        b.putShort((short) id);
        int f = 0;
        if (qr) f |= 0x8000;
        f |= (opcode & 0xF) << 11;
        if (aa) f |= 0x0400;
        if (ad) f |= 0x0020;
        if (cd) f |= 0x0010;
        if (tc) f |= 0x0200;
        if (rd) f |= 0x0100;
        if (ra) f |= 0x0080;
        f |= (rcode & 0xF);
        b.putShort((short) f);
        b.putShort((short) questions.size());
        b.putShort((short) answers.size());
        b.putShort((short) authority.size());
        b.putShort((short) additional.size());

        for (Question q : questions) {
            writeName(b, q.name, comp);
            b.putShort((short) q.type);
            b.putShort((short) q.clazz);
        }
        for (Record r : answers)    writeRR(b, r, comp);
        for (Record r : authority)  writeRR(b, r, comp);
        for (Record r : additional) writeRR(b, r, comp);

        byte[] out = new byte[b.position()];
        b.rewind(); b.get(out);

        // UDP payloads above the limit are truncated; the TC bit tells the
        // client to retry the same query over TCP (RFC 1035 s4.2.1).
        if (out.length > maxLen) {
            DnsMessage t = new DnsMessage();
            t.id = id; t.qr = true; t.aa = aa; t.rd = rd; t.ra = ra; t.tc = true;
            t.rcode = rcode; t.questions.addAll(questions);
            return t.encode(65535);
        }
        return out;
    }

    private void writeRR(ByteBuffer b, Record r, Map<String, Integer> comp) {
        writeName(b, r.name, comp);
        b.putShort((short) r.type);
        b.putShort((short) r.clazz);
        b.putInt((int) r.ttl);
        int lenPos = b.position();
        b.putShort((short) 0);
        int start = b.position();
        RRType.writeRdata(r.type, r.data, b, comp);
        int end = b.position();
        b.putShort(lenPos, (short) (end - start));
    }

    /** Writes a name, emitting a compression pointer when the suffix was already seen. */
    static void writeName(ByteBuffer b, String name, Map<String, Integer> comp) {
        if (name == null || name.equals(".") || name.isEmpty()) { b.put((byte) 0); return; }
        String n = name.endsWith(".") ? name : name + ".";
        n = n.toLowerCase();
        while (!n.isEmpty() && !n.equals(".")) {
            Integer at = comp.get(n);
            if (at != null && at < 0x3FFF) {
                b.putShort((short) (0xC000 | at));
                return;
            }
            comp.put(n, b.position());
            int dot = n.indexOf('.');
            byte[] lbl = n.substring(0, dot).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            b.put((byte) lbl.length);
            b.put(lbl);
            n = n.substring(dot + 1);
        }
        b.put((byte) 0);
    }

    // ---- helpers ---------------------------------------------------------
    public static DnsMessage query(String name, int type) {
        DnsMessage m = new DnsMessage();
        m.id = new Random().nextInt(65536);
        m.rd = true;
        m.questions.add(new Question(norm(name), type, 1));
        return m;
    }

    public DnsMessage reply() {
        DnsMessage m = new DnsMessage();
        m.id = id; m.qr = true; m.rd = rd; m.opcode = opcode;
        m.questions.addAll(questions);
        return m;
    }

    public static String norm(String n) {
        if (n == null || n.isEmpty()) return ".";
        String s = n.toLowerCase();
        return s.endsWith(".") ? s : s + ".";
    }

    public String rcodeName() {
        return switch (rcode) {
            case 0 -> "NOERROR"; case 1 -> "FORMERR"; case 2 -> "SERVFAIL";
            case 3 -> "NXDOMAIN"; case 4 -> "NOTIMP";  case 5 -> "REFUSED";
            default -> "RCODE" + rcode;
        };
    }
}
