package roottrail;

import java.io.File;
import java.nio.file.Files;
import java.util.*;

/**
 * Walks the DNSSEC chain of trust for one answer.
 *
 * The resolver already knows HOW to find an answer. This class asks the
 * separate question: should it be believed? It starts from the one key it
 * trusts without proof - the root trust anchor - and works downwards, each
 * zone's DS record vouching for the next zone's key:
 *
 *   anchor  ==verifies==>  . DNSKEY
 *   . DNSKEY ==verifies==>  in. DS      ==identifies==> in. DNSKEY
 *   in. DNSKEY ==verifies==> bnmit.in. DS ==identifies==> bnmit.in. DNSKEY
 *   bnmit.in. DNSKEY ==verifies==> www.bnmit.in. A
 *
 * Break any link and the answer is BOGUS and must not be returned - a
 * resolver sends SERVFAIL rather than hand over data it cannot vouch for.
 * This is the part that makes cache poisoning pointless: a forged reply
 * has no valid signature, so it is thrown away instead of cached.
 *
 * Not implemented: NSEC / NSEC3, which prove that a name does NOT exist.
 * Denial of existence here is therefore INSECURE rather than SECURE.
 */
public class Validator {

    private final Resolver resolver;
    private Record anchor;                                   // the root DNSKEY we trust outright
    private final Map<String, List<Record>> keyCache = new HashMap<>();
    public  final List<String> log = new ArrayList<>();
    private boolean unsignedDelegation = false;

    public Validator(Resolver resolver, File anchorFile) {
        this.resolver = resolver;
        try {
            String line = new String(Files.readAllBytes(anchorFile.toPath()), "UTF-8").trim();
            int i = line.indexOf("DNSKEY");
            anchor = new Record(".", RRType.DNSKEY, 1, 3600, line.substring(i + 6).trim());
        } catch (Exception e) { anchor = null; }
    }

    public boolean enabled() { return anchor != null; }
    public int anchorTag()   { return anchor == null ? 0 : DnsSec.keyTag(anchor); }

    /** Validate one RRset that the resolver has just obtained. */
    public DnsSec.Status validate(String qname, int qtype) {
        log.clear();
        return validate(qname, qtype, 0);
    }

    private DnsSec.Status validate(String qname, int qtype, int chase) {
        if (anchor == null || chase > 8) return DnsSec.Status.INSECURE;
        try {
            DnsMessage resp = resolver.queryAuthoritative(qname, qtype);
            if (resp == null || resp.answers.isEmpty()) return DnsSec.Status.INSECURE;

            // An answer can hold more than one RRset - a CNAME chain is the
            // common case, and each link is signed separately, sometimes by a
            // different zone. Every one of them has to verify.
            Map<String, List<Record>> sets = new LinkedHashMap<>();
            List<Record> sigs = new ArrayList<>();
            for (Record r : resp.answers) {
                if (r.type == RRType.RRSIG) sigs.add(r);
                else sets.computeIfAbsent(r.name + "|" + r.type, k -> new ArrayList<>()).add(r);
            }
            if (sets.isEmpty()) return DnsSec.Status.INSECURE;
            if (sigs.isEmpty()) {
                log.add("no RRSIG on the answer - this zone is not signed");
                return DnsSec.Status.INSECURE;          // unsigned is not the same as forged
            }

            long now = System.currentTimeMillis() / 1000;
            for (List<Record> rrset : sets.values()) {
                Record first = rrset.get(0);

                // the signatures that cover exactly this RRset
                List<Record> mine = new ArrayList<>();
                for (Record sg : sigs) {
                    DnsSec.Sig parsed = DnsSec.Sig.parse(sg);
                    if (sg.name.equals(first.name) && parsed.typeCovered == first.type) mine.add(sg);
                }
                if (mine.isEmpty()) {
                    log.add("no RRSIG for " + first.name + " " + RRType.name(first.type)
                            + " - unsigned");
                    return DnsSec.Status.INSECURE;
                }

                // the signature names the zone that made it
                String signer = DnsSec.Sig.parse(mine.get(0)).signer;
                unsignedDelegation = false;
                List<Record> keys = keysOf(signer, 0);
                if (keys == null)
                    return unsignedDelegation ? DnsSec.Status.INSECURE : DnsSec.Status.BOGUS;

                if (!DnsSec.verifyAny(rrset, mine, keys, now)) {
                    log.add("SIGNATURE FAILED on " + first.name + " "
                            + RRType.name(first.type) + " - answer rejected");
                    return DnsSec.Status.BOGUS;
                }
                log.add(first.name + " " + RRType.name(first.type)
                        + " verified with " + signer + " key");
            }

            // A CNAME that points into another zone ends this server's
            // authority. The target's own records were signed by that other
            // zone, so they have to be validated there before AD can be set.
            boolean gotAnswer = false;
            String target = null;
            for (List<Record> set : sets.values()) {
                Record f = set.get(0);
                if (f.type == qtype) gotAnswer = true;
                else if (f.type == RRType.CNAME) target = f.data;
            }
            if (!gotAnswer && target != null && qtype != RRType.CNAME)
                return validate(target, qtype, chase + 1);

            return DnsSec.Status.SECURE;

        } catch (Exception e) {
            log.add("validation error: " + e);
            return DnsSec.Status.BOGUS;
        }
    }

    /**
     * The validated DNSKEY set of one zone, fetched and proved on demand.
     * Returns null when the chain is broken.
     */
    private List<Record> keysOf(String zone, int depth) throws Exception {
        zone = DnsMessage.norm(zone);
        if (depth > 12) return null;
        List<Record> cached = keyCache.get(zone);
        if (cached != null) return cached;

        DnsMessage dk = resolver.queryAuthoritative(zone, RRType.DNSKEY);
        if (dk == null) return null;
        List<Record> keys = new ArrayList<>(), keySigs = new ArrayList<>();
        for (Record r : dk.answers) {
            if (r.type == RRType.DNSKEY) keys.add(r);
            else if (r.type == RRType.RRSIG) keySigs.add(r);
        }
        if (keys.isEmpty()) { log.add("no DNSKEY at " + zone); return null; }

        long now = System.currentTimeMillis() / 1000;
        List<Record> trusted = new ArrayList<>();

        if (zone.equals(".")) {
            // the only key believed without proof
            for (Record k : keys) if (k.data.equals(anchor.data)) trusted.add(k);
            if (trusted.isEmpty()) { log.add("root DNSKEY does not match the trust anchor"); return null; }
            log.add("trust anchor matches root DNSKEY (keytag " + DnsSec.keyTag(trusted.get(0)) + ")");
        } else {
            // the parent's DS record says which of these keys to believe
            String parent = parentZoneOf(zone);
            List<Record> parentKeys = keysOf(parent, depth + 1);
            if (parentKeys == null) return null;

            DnsMessage dsResp = resolver.queryAuthoritative(zone, RRType.DS);
            if (dsResp == null) return null;
            List<Record> ds = new ArrayList<>(), dsSigs = new ArrayList<>();
            for (Record r : dsResp.answers) {
                if (r.type == RRType.DS) ds.add(r);
                else if (r.type == RRType.RRSIG) dsSigs.add(r);
            }
            if (ds.isEmpty()) {
                log.add(zone + " has no DS in " + parent + " - unsigned delegation");
                unsignedDelegation = true;
                return null;
            }
            if (!DnsSec.verifyAny(ds, dsSigs, parentKeys, now)) {
                log.add("DS for " + zone + " failed to verify against " + parent);
                return null;
            }
            for (Record k : keys)
                for (Record d : ds)
                    if (DnsSec.dsMatches(d, k, zone)) { trusted.add(k); break; }
            if (trusted.isEmpty()) { log.add("no DNSKEY at " + zone + " matches its DS"); return null; }
            log.add(parent + " DS vouches for " + zone + " key (keytag " + DnsSec.keyTag(trusted.get(0)) + ")");
        }

        // the zone's own DNSKEY set must be signed by one of the keys we now trust
        if (!DnsSec.verifyAny(keys, keySigs, trusted, now)) {
            log.add("DNSKEY RRset at " + zone + " is not correctly self-signed");
            return null;
        }
        keyCache.put(zone, keys);
        return keys;
    }

    /**
     * The zone above this one. Real resolvers learn the zone cut from the
     * delegation they followed; here the lab's zones sit one label apart, so
     * walking up label by label finds it.
     */
    private String parentZoneOf(String zone) {
        return Zone.parent(zone);
    }

    public void clearCache() { keyCache.clear(); }
}
