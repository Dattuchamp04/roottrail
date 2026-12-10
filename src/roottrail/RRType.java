package roottrail;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/** Resource-record types and their RDATA encodings (RFC 1035 s3.3, RFC 3596). */
public final class RRType {
    public static final int A = 1, NS = 2, CNAME = 5, SOA = 6, PTR = 12,
                            MX = 15, TXT = 16, AAAA = 28, ANY = 255;

    public static String name(int t) {
        return switch (t) {
            case A -> "A"; case NS -> "NS"; case CNAME -> "CNAME"; case SOA -> "SOA";
            case PTR -> "PTR"; case MX -> "MX"; case TXT -> "TXT"; case AAAA -> "AAAA";
            case ANY -> "ANY"; default -> "TYPE" + t;
        };
    }

    public static int parse(String s) {
        return switch (s.toUpperCase()) {
            case "A" -> A; case "NS" -> NS; case "CNAME" -> CNAME; case "SOA" -> SOA;
            case "PTR" -> PTR; case "MX" -> MX; case "TXT" -> TXT; case "AAAA" -> AAAA;
            case "ANY" -> ANY;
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
                default: break;
            }
        } catch (Exception e) { throw new RuntimeException("cannot encode " + name(type) + " " + data, e); }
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
