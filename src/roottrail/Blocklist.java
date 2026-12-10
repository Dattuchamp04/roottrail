package roottrail;

import java.io.File;
import java.nio.file.Files;
import java.util.*;

/** Domain-suffix blocklist: a blocked domain also blocks all of its sub-domains. */
public class Blocklist {
    private final Set<String> suffixes = new LinkedHashSet<>();

    public static Blocklist load(File f) {
        Blocklist b = new Blocklist();
        try {
            if (f.exists())
                for (String l : Files.readAllLines(f.toPath())) {
                    l = l.replaceAll("#.*", "").trim();
                    if (!l.isEmpty()) b.suffixes.add(DnsMessage.norm(l));
                }
        } catch (Exception ignored) { }
        return b;
    }

    public boolean blocks(String name) {
        for (String s : suffixes) if (name.equals(s) || name.endsWith("." + s)) return true;
        return false;
    }
    public int size() { return suffixes.size(); }
}
