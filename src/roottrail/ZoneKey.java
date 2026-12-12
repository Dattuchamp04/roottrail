package roottrail;

import java.io.File;
import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;

/**
 * The signing key for one zone, kept in ./dnssec/&lt;zone&gt;key.
 *
 * One 2048-bit RSA key per zone acts as both key-signing key and
 * zone-signing key (flags 257). Real deployments separate the two so the
 * zone-signing key can be rotated without touching the parent's DS record;
 * combining them keeps this project readable, and the validation path is
 * identical either way.
 *
 * Signatures are generated fresh when a server starts rather than stored in
 * the zone file, so they can never be found expired during a demonstration.
 */
public class ZoneKey {

    public final String zone;
    public final KeyPair pair;
    public final Record dnskey;      // the public half, as a DNSKEY record
    public final int tag;

    private ZoneKey(String zone, KeyPair pair, long ttl) {
        this.zone = DnsMessage.norm(zone);
        this.pair = pair;
        this.dnskey = new Record(this.zone, RRType.DNSKEY, 1, ttl,
                DnsSec.dnskeyRdata(pair.getPublic(), DnsSec.FLAG_ZONE_KEY | DnsSec.FLAG_SEP));
        this.tag = DnsSec.keyTag(this.dnskey);
    }

    /** Load the zone's key, generating and saving one the first time. */
    public static ZoneKey loadOrCreate(File dir, String zone, long ttl) throws Exception {
        dir.mkdirs();
        File f = new File(dir, fileName(zone));
        KeyPair kp;
        if (f.exists()) {
            String[] parts = new String(Files.readAllBytes(f.toPath()), "UTF-8").trim().split("\\s+");
            PrivateKey priv = KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(RRType.unb64(parts[0])));
            PublicKey pub = KeyFactory.getInstance("RSA")
                    .generatePublic(new java.security.spec.X509EncodedKeySpec(RRType.unb64(parts[1])));
            kp = new KeyPair(pub, priv);
        } else {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            kp = g.generateKeyPair();
            Files.write(f.toPath(), (RRType.b64(kp.getPrivate().getEncoded()) + "\n"
                    + RRType.b64(kp.getPublic().getEncoded()) + "\n").getBytes("UTF-8"));
        }
        return new ZoneKey(zone, kp, ttl);
    }

    /** Load only if a key already exists; null when the zone is unsigned. */
    public static ZoneKey loadIfPresent(File dir, String zone, long ttl) {
        try {
            return new File(dir, fileName(zone)).exists() ? loadOrCreate(dir, zone, ttl) : null;
        } catch (Exception e) { return null; }
    }

    static String fileName(String zone) {
        String z = DnsMessage.norm(zone);
        return (z.equals(".") ? "root" : z.substring(0, z.length() - 1)) + ".key";
    }

    /** The DS record the PARENT zone must publish to vouch for this key. */
    public Record dsRecord(long ttl) throws Exception {
        return DnsSec.makeDs(dnskey, zone, ttl);
    }

    public PrivateKey priv() { return pair.getPrivate(); }

    @Override public String toString() {
        return zone + "  keytag=" + tag + "  RSASHA256/2048";
    }
}
