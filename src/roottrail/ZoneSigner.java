package roottrail;

import java.io.File;
import java.nio.file.*;
import java.util.*;

/**
 * One-time setup for DNSSEC: give every zone a key, and write each child's
 * DS record into its parent's zone file so the chain of trust is complete.
 *
 *     java -cp out roottrail.ZoneSigner zones
 *
 * The private keys land in ./dnssec. The root's DNSKEY is also written to
 * ./dnssec/root.anchor, which is the resolver's trust anchor - the one key
 * it believes without being told by anybody else. On the real Internet that
 * anchor is the IANA root key, distributed with the resolver software.
 *
 * Signatures themselves are NOT written here. Each authoritative server
 * signs its zone in memory when it starts, so a signature can never be
 * found expired.
 */
public class ZoneSigner {

    public static void main(String[] args) throws Exception {
        File zoneDir = new File(args.length > 0 ? args[0] : "zones");
        File keyDir  = new File(args.length > 1 ? args[1] : "dnssec");
        keyDir.mkdirs();

        File[] files = zoneDir.listFiles((d, n) -> n.endsWith(".zone"));
        if (files == null || files.length == 0) { System.out.println("no zone files in " + zoneDir); return; }
        Arrays.sort(files);

        System.out.println();
        System.out.println("  ============================================================");
        System.out.println("   RootTrail  :  DNSSEC key generation and delegation signing");
        System.out.println("  ============================================================");

        // ---- one key per zone
        Map<String, ZoneKey> keys = new LinkedHashMap<>();
        Map<String, File> fileOf = new LinkedHashMap<>();
        for (File f : files) {
            Zone z = Zone.load(f);
            ZoneKey k = ZoneKey.loadOrCreate(keyDir, z.origin, 3600);
            keys.put(z.origin, k);
            fileOf.put(z.origin, f);
            System.out.printf("   key    %-16s keytag %-6d %s%n", z.origin, k.tag,
                    new File(keyDir, ZoneKey.fileName(z.origin)).getName());
        }

        // ---- each child's DS goes into its parent's zone file
        System.out.println("  ------------------------------------------------------------");
        for (String child : keys.keySet()) {
            if (child.equals(".")) continue;
            String parent = parentZoneOf(child, keys.keySet());
            if (parent == null) { System.out.println("   skip   " + child + " (no parent zone here)"); continue; }

            Record ds = keys.get(child).dsRecord(86400);
            writeDs(fileOf.get(parent), parent, child, ds);
            System.out.printf("   DS     %-16s -> written into %-18s keytag %d%n",
                    child, fileOf.get(parent).getName(), keys.get(child).tag);
        }

        // ---- the trust anchor
        ZoneKey root = keys.get(".");
        if (root != null) {
            Files.write(new File(keyDir, "root.anchor").toPath(),
                    (". IN DNSKEY " + root.dnskey.data + "\n").getBytes("UTF-8"));
            System.out.println("  ------------------------------------------------------------");
            System.out.println("   trust anchor written: dnssec/root.anchor   (root keytag "
                    + root.tag + ")");
        }
        System.out.println();
        System.out.println("   Start the servers again to pick up the new keys.");
        System.out.println();
    }

    /** The closest enclosing zone we also serve. */
    static String parentZoneOf(String child, Set<String> zones) {
        for (String n = Zone.parent(child); ; n = Zone.parent(n)) {
            if (zones.contains(n)) return n;
            if (n.equals(".")) return null;
        }
    }

    /**
     * Put the DS line into the parent's zone file, replacing any earlier one
     * for the same child. The name is written relative to the parent's
     * $ORIGIN, which is how zone files normally read.
     */
    static void writeDs(File parentFile, String parentOrigin, String child, Record ds) throws Exception {
        List<String> lines = new ArrayList<>(Files.readAllLines(parentFile.toPath()));
        String rel = child.substring(0, child.length() - 1);
        if (parentOrigin.equals(".")) rel = rel + ".";
        else rel = rel.substring(0, rel.length() - parentOrigin.length());

        String marker = "; DNSSEC delegation for " + child;
        String line = String.format("%-15s IN DS   %s", rel, ds.data);

        // drop any previous block we wrote for this child
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).startsWith(marker)) {
                lines.remove(i);
                if (i < lines.size()) lines.remove(i);
                break;
            }
        }
        lines.add("");
        lines.add(marker);
        lines.add(line);
        Files.write(parentFile.toPath(), String.join("\n", lines).getBytes("UTF-8"));
    }
}
