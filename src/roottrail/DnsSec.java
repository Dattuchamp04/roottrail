package roottrail;

import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.*;
import java.util.*;

/**
 * DNSSEC (RFC 4033 / 4034 / 4035).
 *
 * Plain DNS has no way to tell a real answer from a forged one: whatever
 * arrives first and matches the question is believed. DNSSEC fixes that by
 * having each zone sign its records, so a resolver can verify a reply came
 * from the zone that owns it and was not altered on the way.
 *
 *   DNSKEY  the zone's public key
 *   RRSIG   a signature over one RRset, made with the matching private key
 *   DS      a hash of a child zone's DNSKEY, published by the PARENT
 *
 * The parent vouches for the child, so trust flows down the same tree that
 * delegation does:
 *
 *   trust anchor (root DNSKEY)
 *        -> validates the root's own DNSKEY RRset
 *        -> root signs DS for .in         -> validates .in's DNSKEY
 *        -> .in  signs DS for bnmit.in    -> validates bnmit.in's DNSKEY
 *        -> bnmit.in signs www.bnmit.in A -> the answer is authentic
 *
 * Supported algorithm: 8, RSA/SHA-256 (RFC 5702). Denial of existence
 * (NSEC / NSEC3) is NOT implemented - see the limitations note in the README.
 */
public final class DnsSec {

    public static final int ALGORITHM_RSASHA256 = 8;
    public static final int DIGEST_SHA256 = 2;
    public static final int FLAG_ZONE_KEY = 0x0100;   // bit 7
    public static final int FLAG_SEP      = 0x0001;   // "secure entry point" (KSK)

    /** The outcome of validating one answer. */
    public enum Status {
        SECURE,      // a signature chained to the trust anchor and verified
        INSECURE,    // the zone is not signed; no claim either way
        BOGUS        // signatures exist but do not verify - the answer is rejected
    }

    // =====================================================================
    //  CANONICAL FORM  (RFC 4034 s6)
    // =====================================================================

    /**
     * RDATA exactly as it must appear when signing: names expanded (never
     * compressed) and lower-cased. A fresh compression map per record means
     * no pointer can ever be emitted.
     */
    public static byte[] canonicalRdata(Record r) {
        ByteBuffer b = ByteBuffer.allocate(8192);
        RRType.writeRdata(r.type, r.data, b, new HashMap<>());
        byte[] out = new byte[b.position()];
        b.rewind();
        b.get(out);
        return out;
    }

    /** An owner name in canonical form: lower-case, uncompressed, root-terminated. */
    public static byte[] canonicalName(String name) {
        ByteBuffer b = ByteBuffer.allocate(512);
        DnsMessage.writeName(b, name.toLowerCase(), new HashMap<>());
        byte[] out = new byte[b.position()];
        b.rewind();
        b.get(out);
        return out;
    }

    /**
     * The exact byte sequence a signature covers:
     *
     *     RRSIG_RDATA (everything except the signature itself)
     *   | RR(1) | RR(2) | ...        in canonical order
     *
     * where each RR is  owner | type | class | original TTL | rdlength | rdata.
     */
    public static byte[] signedData(Sig sig, List<Record> rrset) {
        ByteBuffer b = ByteBuffer.allocate(65536);

        // ---- the RRSIG RDATA, minus the signature field
        b.putShort((short) sig.typeCovered);
        b.put((byte) sig.algorithm);
        b.put((byte) sig.labels);
        b.putInt((int) sig.originalTtl);
        b.putInt((int) sig.expiration);
        b.putInt((int) sig.inception);
        b.putShort((short) sig.keyTag);
        b.put(canonicalName(sig.signer));

        // ---- every record of the RRset, sorted by canonical RDATA
        List<byte[]> rdatas = new ArrayList<>();
        for (Record r : rrset) rdatas.add(canonicalRdata(r));
        rdatas.sort(DnsSec::compareUnsigned);

        byte[] owner = canonicalName(rrset.get(0).name);
        for (byte[] rd : rdatas) {
            b.put(owner);
            b.putShort((short) rrset.get(0).type);
            b.putShort((short) 1);                       // class IN
            b.putInt((int) sig.originalTtl);             // the ORIGINAL ttl, not the cached one
            b.putShort((short) rd.length);
            b.put(rd);
        }
        byte[] out = new byte[b.position()];
        b.rewind();
        b.get(out);
        return out;
    }

    /** Byte-wise unsigned comparison, as RFC 4034 s6.3 requires. */
    static int compareUnsigned(byte[] x, byte[] y) {
        int n = Math.min(x.length, y.length);
        for (int i = 0; i < n; i++) {
            int a = x[i] & 0xFF, c = y[i] & 0xFF;
            if (a != c) return a - c;
        }
        return x.length - y.length;
    }

    // =====================================================================
    //  KEY TAG  (RFC 4034 Appendix B)
    // =====================================================================

    /** A 16-bit fingerprint that says which key made a signature. */
    public static int keyTag(Record dnskey) {
        byte[] rd = canonicalRdata(dnskey);
        long acc = 0;
        for (int i = 0; i < rd.length; i++)
            acc += ((i & 1) == 0) ? ((long) (rd[i] & 0xFF) << 8) : (rd[i] & 0xFF);
        acc += (acc >> 16) & 0xFFFF;
        return (int) (acc & 0xFFFF);
    }

    /** The DS record a parent zone should publish for this child key. */
    public static Record makeDs(Record dnskey, String ownerName, long ttl) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(canonicalName(ownerName));
        md.update(canonicalRdata(dnskey));
        String data = keyTag(dnskey) + " " + ALGORITHM_RSASHA256 + " " + DIGEST_SHA256
                + " " + RRType.hex(md.digest());
        return new Record(ownerName, RRType.DS, 1, ttl, data);
    }

    /** Does this DS record really refer to this DNSKEY? */
    public static boolean dsMatches(Record ds, Record dnskey, String ownerName) {
        try {
            String[] p = ds.data.trim().split("\\s+");
            if (Integer.parseInt(p[0]) != keyTag(dnskey)) return false;
            if (Integer.parseInt(p[2]) != DIGEST_SHA256) return false;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(canonicalName(ownerName));
            md.update(canonicalRdata(dnskey));
            return RRType.hex(md.digest()).equalsIgnoreCase(p[3]);
        } catch (Exception e) { return false; }
    }

    // =====================================================================
    //  RRSIG
    // =====================================================================

    /** A parsed RRSIG record. */
    public static class Sig {
        public int typeCovered, algorithm, labels, keyTag;
        public long originalTtl, expiration, inception;
        public String signer;
        public byte[] signature;

        public static Sig parse(Record r) {
            String[] p = r.data.trim().split("\\s+");
            Sig s = new Sig();
            s.typeCovered = RRType.parse(p[0]);
            s.algorithm   = Integer.parseInt(p[1]);
            s.labels      = Integer.parseInt(p[2]);
            s.originalTtl = Long.parseLong(p[3]);
            s.expiration  = Long.parseLong(p[4]);
            s.inception   = Long.parseLong(p[5]);
            s.keyTag      = Integer.parseInt(p[6]);
            s.signer      = DnsMessage.norm(p[7]);
            s.signature   = RRType.unb64(p[8]);
            return s;
        }

        public String toRdata() {
            return RRType.name(typeCovered) + " " + algorithm + " " + labels + " " + originalTtl
                    + " " + expiration + " " + inception + " " + keyTag + " " + signer
                    + " " + RRType.b64(signature);
        }

        public boolean timeValid(long nowEpoch) {
            return nowEpoch >= inception && nowEpoch <= expiration;
        }
    }

    /** Number of labels in a name, not counting the root (RFC 4034 s3.1.3). */
    public static int labelCount(String name) {
        String n = DnsMessage.norm(name);
        if (n.equals(".")) return 0;
        int c = 0;
        for (String part : n.split("\\.")) if (!part.isEmpty()) c++;
        return c;
    }

    // =====================================================================
    //  KEY MATERIAL
    // =====================================================================

    /** DNSKEY RDATA carries an RSA public key in the form of RFC 3110. */
    public static PublicKey publicKeyOf(Record dnskey) throws Exception {
        String[] p = dnskey.data.trim().split("\\s+");
        if (Integer.parseInt(p[2]) != ALGORITHM_RSASHA256)
            throw new IllegalArgumentException("unsupported DNSKEY algorithm " + p[2]);
        byte[] k = RRType.unb64(p[3]);

        int i = 0, expLen = k[0] & 0xFF;
        if (expLen == 0) {                       // a length of 0 means the next 2 bytes hold it
            expLen = ((k[1] & 0xFF) << 8) | (k[2] & 0xFF);
            i = 3;
        } else i = 1;
        byte[] exp = Arrays.copyOfRange(k, i, i + expLen);
        byte[] mod = Arrays.copyOfRange(k, i + expLen, k.length);
        RSAPublicKeySpec spec = new RSAPublicKeySpec(
                new java.math.BigInteger(1, mod), new java.math.BigInteger(1, exp));
        return KeyFactory.getInstance("RSA").generatePublic(spec);
    }

    /** The reverse: an RSA public key as DNSKEY presentation text. */
    public static String dnskeyRdata(PublicKey pub, int flags) {
        java.security.interfaces.RSAPublicKey rsa = (java.security.interfaces.RSAPublicKey) pub;
        byte[] exp = trim(rsa.getPublicExponent().toByteArray());
        byte[] mod = trim(rsa.getModulus().toByteArray());
        ByteBuffer b = ByteBuffer.allocate(exp.length + mod.length + 3);
        if (exp.length < 256) b.put((byte) exp.length);
        else { b.put((byte) 0); b.putShort((short) exp.length); }
        b.put(exp).put(mod);
        byte[] key = new byte[b.position()];
        b.rewind(); b.get(key);
        return flags + " 3 " + ALGORITHM_RSASHA256 + " " + RRType.b64(key);
    }

    /** BigInteger.toByteArray() can prepend a zero sign byte; DNSKEY must not have it. */
    private static byte[] trim(byte[] x) {
        int i = 0;
        while (i < x.length - 1 && x[i] == 0) i++;
        return Arrays.copyOfRange(x, i, x.length);
    }

    // =====================================================================
    //  VERIFY
    // =====================================================================

    /** Verify one RRSIG over one RRset with one candidate key. */
    public static boolean verify(List<Record> rrset, Record rrsigRecord, Record dnskey, long now) {
        try {
            Sig sig = Sig.parse(rrsigRecord);
            if (sig.algorithm != ALGORITHM_RSASHA256) return false;
            if (!sig.timeValid(now)) return false;
            if (sig.keyTag != keyTag(dnskey)) return false;
            if (rrset.isEmpty() || sig.typeCovered != rrset.get(0).type) return false;
            if (sig.labels > labelCount(rrset.get(0).name)) return false;

            Signature v = Signature.getInstance("SHA256withRSA");
            v.initVerify(publicKeyOf(dnskey));
            v.update(signedData(sig, rrset));
            return v.verify(sig.signature);
        } catch (Exception e) { return false; }
    }

    /** True when any key in the set validates any of the signatures. */
    public static boolean verifyAny(List<Record> rrset, List<Record> sigs, List<Record> keys, long now) {
        for (Record sig : sigs)
            for (Record k : keys)
                if (verify(rrset, sig, k, now)) return true;
        return false;
    }

    /** Sign an RRset. Used by the authoritative servers at start-up. */
    public static Record sign(List<Record> rrset, PrivateKey priv, Record dnskey,
                              String signerZone, long inception, long expiration) throws Exception {
        Sig s = new Sig();
        s.typeCovered = rrset.get(0).type;
        s.algorithm   = ALGORITHM_RSASHA256;
        s.labels      = labelCount(rrset.get(0).name);
        s.originalTtl = rrset.get(0).ttl;
        s.inception   = inception;
        s.expiration  = expiration;
        s.keyTag      = keyTag(dnskey);
        s.signer      = DnsMessage.norm(signerZone);
        s.signature   = new byte[0];

        Signature sg = Signature.getInstance("SHA256withRSA");
        sg.initSign(priv);
        sg.update(signedData(s, rrset));
        s.signature = sg.sign();

        return new Record(rrset.get(0).name, RRType.RRSIG, 1, rrset.get(0).ttl, s.toRdata());
    }

    private DnsSec() {}
}
