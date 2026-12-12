package roottrail;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/** Resource-record types and their RDATA encodings (RFC 1035 s3.3, RFC 3596). */
public final class RRType {
    public static final int A = 1, NS = 2, CNAME = 5, SOA = 6, PTR = 12,
                            MX = 15, TXT = 16, AAAA = 28, ANY = 255;
    // EDNS(0) and DNSSEC
    public static final int OPT = 41, DS = 43, RRSIG = 46, NSEC = 47, DNSKEY = 48;

    public static String name(int t) {
        return switch (t) {
            case A -> "A"; case NS -> "NS"; case CNAME -> "CNAME"; case SOA -> "SOA";
            case PTR -> "PTR"; case MX -> "MX"; case TXT -> "TXT"; case AAAA -> "AAAA";
            case ANY -> "ANY";
            case OPT -> "OPT"; case DS -> "DS"; case RRSIG -> "RRSIG";
            case NSEC -> "NSEC"; case DNSKEY -> "DNSKEY";
            default -> "TYPE" + t;
        };
    }

    public static int parse(String s) {
        return switch (s.toUpperCase()) {
            case "A" -> A; case "NS" -> NS; case "CNAME" -> CNAME; case "SOA" -> SOA;
            case "PTR" -> PTR; case "MX" -> MX; case "TXT" -> TXT; case "AAAA" -> AAAA;
            case "ANY" -> ANY;
            case "OPT" -> OPT; case "DS" -> DS; case "RRSIG" -> RRSIG;
            case "NSEC" -> NSEC; case "DNSKEY" -> DNSKEY;
            default -> s.toUpperCase().startsWith("TYPE") ? Integer.parseInt(s.substring(4)) : -1;
        };
    }

    // ---- RDATA -> presentation text --------------------------------------
    static String readRdata(int type, ByteBuffer b, byte[] raw, int len) {
        try {
            switch (type) {
                case A: {
                    byte[] ip = new byte[4]; b.get(ip);
                    return InetAddress.getByAddress(ip).getHostAddress();
                }
                case AAAA: {
                    byte[] ip = new byte[16]; b.get(ip);
                    return compress6(InetAddress.getByAddress(ip).getHostAddress());
                }
                case NS: case CNAME: case PTR:
                    return DnsMessage.readName(b, raw);
                case MX: {
                    int pref = b.getShort() & 0xFFFF;
                    return pref + " " + DnsMessage.readName(b, raw);
                }
                case TXT: {
                    int end = b.position() + len;
                    StringBuilder sb = new StringBuilder();
                    while (b.position() < end) {
                        int l = b.get() & 0xFF;
                        byte[] s = new byte[l]; b.get(s);
                        sb.append(new String(s, StandardCharsets.UTF_8));
                    }
                    return sb.toString();
                }
                case SOA: {
                    String mname = DnsMessage.readName(b, raw);
                    String rname = DnsMessage.readName(b, raw);
                    return mname + " " + rname + " " + (b.getInt() & 0xFFFFFFFFL) + " "
                            + b.getInt() + " " + b.getInt() + " " + b.getInt() + " "
                            + (b.getInt() & 0xFFFFFFFFL);
                }
                case OPT: {
                    byte[] d = new byte[len]; b.get(d);     // options we do not use
                    return "";
                }
                case DNSKEY: {
                    int flags = b.getShort() & 0xFFFF;
                    int proto = b.get() & 0xFF;
                    int alg   = b.get() & 0xFF;
                    byte[] key = new byte[len - 4]; b.get(key);
                    return flags + " " + proto + " " + alg + " " + b64(key);
                }
                case DS: {
                    int tag = b.getShort() & 0xFFFF;
                    int alg = b.get() & 0xFF;
                    int dt  = b.get() & 0xFF;
                    byte[] dig = new byte[len - 4]; b.get(dig);
                    return tag + " " + alg + " " + dt + " " + hex(dig);
                }
                case RRSIG: {
                    int start = b.position();
                    int covered = b.getShort() & 0xFFFF;
                    int alg = b.get() & 0xFF;
                    int labels = b.get() & 0xFF;
                    long ottl = b.getInt() & 0xFFFFFFFFL;
                    long exp  = b.getInt() & 0xFFFFFFFFL;
                    long inc  = b.getInt() & 0xFFFFFFFFL;
                    int tag = b.getShort() & 0xFFFF;
                    String signer = DnsMessage.readName(b, raw);
                    int consumed = b.position() - start;
                    byte[] sig = new byte[len - consumed]; b.get(sig);
                    return name(covered) + " " + alg + " " + labels + " " + ottl + " "
                            + exp + " " + inc + " " + tag + " " + signer + " " + b64(sig);
                }
                default: {
                    byte[] d = new byte[len]; b.get(d);
                    StringBuilder sb = new StringBuilder("\\# " + len + " ");
                    for (byte x : d) sb.append(String.format("%02x", x));
                    return sb.toString();
                }
            }
        } catch (Exception e) { return "<bad rdata>"; }
    }

    // ---- presentation text -> RDATA --------------------------------------
    static void writeRdata(int type, String data, ByteBuffer b, Map<String, Integer> comp) {
        try {
            switch (type) {
                case A: case AAAA:
                    b.put(InetAddress.getByName(data).getAddress()); break;
                case NS: case CNAME: case PTR:
                    DnsMessage.writeName(b, data, comp); break;
                case MX: {
                    String[] p = data.trim().split("\\s+");
                    b.putShort((short) Integer.parseInt(p[0]));
                    DnsMessage.writeName(b, p[1], comp); break;
                }
                case TXT: {
                    byte[] all = data.getBytes(StandardCharsets.UTF_8);
                    int i = 0;
                    do {                                    // character-strings are <= 255 bytes
                        int n = Math.min(255, all.length - i);
                        b.put((byte) n); b.put(all, i, n); i += n;
                    } while (i < all.length);
                    break;
                }
                case SOA: {
                    String[] p = data.trim().split("\\s+");
                    DnsMessage.writeName(b, p[0], comp);
                    DnsMessage.writeName(b, p[1], comp);
                    for (int i = 2; i < 7; i++) b.putInt((int) Long.parseLong(p[i]));
                    break;
                }
                case OPT: break;                            // no options emitted
                case DNSKEY: {
                    String[] p = data.trim().split("\\s+");
                    b.putShort((short) Integer.parseInt(p[0]));
                    b.put((byte) Integer.parseInt(p[1]));
                    b.put((byte) Integer.parseInt(p[2]));
                    b.put(unb64(p[3]));
                    break;
                }
                case DS: {
                    String[] p = data.trim().split("\\s+");
                    b.putShort((short) Integer.parseInt(p[0]));
                    b.put((byte) Integer.parseInt(p[1]));
                    b.put((byte) Integer.parseInt(p[2]));
                    b.put(unhex(p[3]));
                    break;
                }
                case RRSIG: {
                    String[] p = data.trim().split("\\s+");
                    b.putShort((short) parse(p[0]));
                    b.put((byte) Integer.parseInt(p[1]));
                    b.put((byte) Integer.parseInt(p[2]));
                    b.putInt((int) Long.parseLong(p[3]));
                    b.putInt((int) Long.parseLong(p[4]));
                    b.putInt((int) Long.parseLong(p[5]));
                    b.putShort((short) Integer.parseInt(p[6]));
                    DnsMessage.writeName(b, p[7], comp);
                    b.put(unb64(p[8]));
                    break;
                }
                default: break;
            }
        } catch (Exception e) { throw new RuntimeException("cannot encode " + name(type) + " " + data, e); }
    }

    // ---- small encoders shared by the DNSSEC record types ----------------
    public static String b64(byte[] x)   { return java.util.Base64.getEncoder().encodeToString(x); }
    public static byte[] unb64(String s) { return java.util.Base64.getDecoder().decode(s); }
    public static String hex(byte[] x) {
        StringBuilder sb = new StringBuilder();
        for (byte v : x) sb.append(String.format("%02X", v));
        return sb.toString();
    }
    public static byte[] unhex(String s) {
        byte[] o = new byte[s.length() / 2];
        for (int i = 0; i < o.length; i++) o[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return o;
    }

    /** RFC 5952: collapse the longest run of zero groups to "::". */
    static String compress6(String full) {
        String[] g = full.split(":");
        int bestS = -1, bestL = 0;
        for (int i = 0; i < g.length; ) {
            if (g[i].equals("0")) { int j = i; while (j < g.length && g[j].equals("0")) j++;
                if (j - i > bestL && j - i > 1) { bestS = i; bestL = j - i; } i = j; }
            else i++;
        }
        if (bestS < 0) return full;
        String left = String.join(":", java.util.Arrays.copyOfRange(g, 0, bestS));
        String right = String.join(":", java.util.Arrays.copyOfRange(g, bestS + bestL, g.length));
        return left + "::" + right;
    }

    private RRType() {}
}
