package roottrail;

import java.io.File;
import java.nio.file.Files;
import java.util.*;

/**
 * Boots a self-contained miniature Internet naming hierarchy on one machine:
 * a root server, TLD servers and second-level authoritative servers, each on
 * its own IP address, all loaded from the zone files in ./zones.
 * Every zone file declares its server with a header line:
 *     ; @server <ip> <label>
 */
public class MiniInternet {

    public static void main(String[] args) throws Exception {
        File dir = new File(args.length > 0 ? args[0] : "zones");
        boolean quiet = Arrays.asList(args).contains("--quiet");
        boolean wan   = Arrays.asList(args).contains("--wan");

        Net.mode = Net.multiIpSupported() ? "multi-ip" : "portmap";
        Net.saveModeFile();

        System.out.println();
        System.out.println("  ==============================================================");
        System.out.println("   RootTrail  :  Mini-Internet DNS hierarchy");
        System.out.println("   network mode: " + Net.mode
                + (Net.mode.equals("portmap") ? "  (this OS only allows 127.0.0.1)" : ""));
        if (wan) System.out.println("   WAN emulation: root 25 ms, TLD 35 ms, authoritative 45 ms per reply");
        System.out.println("  ==============================================================");

        File[] files = dir.listFiles((d, n) -> n.endsWith(".zone"));
        if (files == null || files.length == 0) { System.out.println("no zone files in " + dir); return; }
        int signed = 0;
        String tamper = null;
        for (String a : args) if (a.startsWith("--tamper=")) tamper = DnsMessage.norm(a.substring(9));
        Arrays.sort(files);

        for (File f : files) {
            String ip = null, label = f.getName();
            for (String l : Files.readAllLines(f.toPath())) {
                if (l.startsWith("; @server")) {
                    String[] p = l.trim().split("\\s+");
                    ip = p[2]; label = p.length > 3 ? p[3] : label;
                    break;
                }
            }
            if (ip == null) { System.out.println("  skip " + f.getName() + " (no @server line)"); continue; }
            Zone z = Zone.load(f);
            // sign the zone in memory if a key was generated for it
            ZoneKey zk = ZoneKey.loadIfPresent(new File("dnssec"), z.origin, 3600);
            if (zk != null) { z.signWith(zk, 30L * 86400); signed++; }
            if (tamper != null && z.tamper(tamper, RRType.A, "6.6.6.6"))
                System.out.println("  !! TAMPERED: " + tamper + " A changed to 6.6.6.6 AFTER signing");
            AuthServer s = new AuthServer(z, ip, label);
            s.verbose = !quiet;
            if (wan) s.wanDelayMs = label.equals("ROOT") ? 25 : label.startsWith("TLD") || label.startsWith("SLD") ? 35 : 45;
            s.start();
        }
        System.out.println("  --------------------------------------------------------------");
        System.out.println("  DNSSEC         : " + (signed > 0
                ? signed + " zone(s) signed, RSASHA256   (run ZoneSigner to re-key)"
                : "off - run:  java -cp out roottrail.ZoneSigner zones"));
        System.out.println("  all name servers up. query log follows (Ctrl+C to stop)");
        System.out.println();
        Thread.currentThread().join();
    }
}
