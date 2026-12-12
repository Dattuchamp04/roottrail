package roottrail;

import java.io.*;
import java.util.*;

/**
 * Spotting algorithmically generated domain names.
 *
 * Malware does not hard-code the address of its command-and-control server,
 * because one address is one takedown. Instead both the malware and its
 * operator run the same generator each day and produce a few hundred names
 * such as kqxvbmzpwlrt.com. The operator registers one; the infected machine
 * looks up all of them until something answers. A blocklist cannot keep up,
 * because tomorrow's names do not exist yet.
 *
 * What a blocklist cannot do, statistics can. Human-chosen names inherit the
 * letter patterns of a language - "th", "er", "on" are common, "qx" and "vk"
 * are not - while a generator draws letters uniformly and leaves a different
 * fingerprint:
 *
 *   entropy        a generated label uses its alphabet evenly; a real one
 *                  repeats letters, so its Shannon entropy is lower
 *   bigram score   the average log-probability of each letter pair under an
 *                  English model; the single strongest signal
 *   consonants     "kqxvbm" - a run of six consonants is rare in real names
 *   vowel ratio    real labels sit near a third vowels; generated ones drift
 *   digits         a long hex-looking string of digits and letters is a tell
 *
 * The five are combined into 0-100. Nothing here blocks anything on its own:
 * a score is evidence, logged next to the query, and the thresholds are
 * printed so they can be argued with. That is deliberate - a resolver that
 * silently drops names on a guess is worse than one that does not try.
 */
public class Dga {

    public static final double SUSPICIOUS = 55, LIKELY = 70;

    private final Map<String, Double> bigrams = new HashMap<>();
    private double floorScore = -9.0;                    // used when a pair is unknown
    public  boolean loaded = false;

    private static final String VOWELS = "aeiou";

    public Dga(File model) {
        try (BufferedReader r = new BufferedReader(new FileReader(model))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("#") || line.isBlank()) continue;
                String[] p = line.trim().split("\\s+");
                if (p[0].length() == 2) bigrams.put(p[0], Double.parseDouble(p[1]));
            }
            loaded = !bigrams.isEmpty();
            if (loaded) floorScore = bigrams.values().stream()
                    .mapToDouble(Double::doubleValue).min().orElse(-9.0);
        } catch (Exception e) { loaded = false; }
    }

    /** The findings for one name. */
    public static class Score {
        public double value;                 // 0 (ordinary) .. 100 (looks generated)
        public double entropy, bigram, vowelRatio, digitRatio;
        public int maxConsonantRun, length;
        public String label = "", verdict = "ordinary";

        public Map<String, Object> json() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("label", label);
            m.put("score", Math.round(value * 10) / 10.0);
            m.put("verdict", verdict);
            m.put("entropy", Math.round(entropy * 100) / 100.0);
            m.put("bigram", Math.round(bigram * 100) / 100.0);
            m.put("consonantRun", maxConsonantRun);
            m.put("vowelRatio", Math.round(vowelRatio * 100) / 100.0);
            m.put("digitRatio", Math.round(digitRatio * 100) / 100.0);
            m.put("length", length);
            return m;
        }
    }

    /** Score the most specific label of a name: for a.b.example.com that is "a". */
    public Score score(String name) {
        Score s = new Score();
        String n = DnsMessage.norm(name);
        String label = n.equals(".") ? "" : n.split("\\.")[0].toLowerCase();
        s.label = label;
        s.length = label.length();
        if (label.length() < 6) return s;        // too short to say anything useful

        // ---- 1. Shannon entropy over the label's own characters
        Map<Character, Integer> freq = new HashMap<>();
        for (char c : label.toCharArray()) freq.merge(c, 1, Integer::sum);
        double h = 0;
        for (int c : freq.values()) {
            double p = (double) c / label.length();
            h -= p * (Math.log(p) / Math.log(2));
        }
        s.entropy = h;

        // ---- 2. average log-probability of the character pairs.
        // Digits are folded to '#' rather than dropped: a label that is
        // mostly hex is exactly the case the detector must not miss, and
        // dropping the digits would hide it.
        String folded = label.replaceAll("[0-9]", "#").replaceAll("[^a-z#-]", "");
        String padded = "^" + folded + "$";
        double sum = 0; int pairs = 0;
        for (int i = 0; i + 1 < padded.length(); i++) {
            sum += bigrams.getOrDefault(padded.substring(i, i + 2), floorScore);
            pairs++;
        }
        s.bigram = pairs == 0 ? floorScore : sum / pairs;

        // ---- 3. the longest run of consonants
        int run = 0, best = 0, vowels = 0, digits = 0;
        for (char c : label.toCharArray()) {
            if (Character.isDigit(c)) { digits++; run = 0; continue; }
            if (VOWELS.indexOf(c) >= 0) { vowels++; run = 0; }
            else if (c >= 'a' && c <= 'z') { run++; best = Math.max(best, run); }
            else run = 0;
        }
        s.maxConsonantRun = best;
        s.vowelRatio = (double) vowels / label.length();
        s.digitRatio = (double) digits / label.length();

        // ---- combine. Each term is scaled to roughly 0..1 before weighting.
        // Scales come from the measured range of each feature over the two
        // sets in main(): real labels bottom out near a bigram score of -3.1,
        // generated ones run from -3.6 down past -6.
        double fBigram   = clamp((-s.bigram - 3.05) / 1.75);        // -3.05 ordinary .. -4.8 random
        double fEntropy  = clamp((s.entropy - 2.7) / 1.2);          //   2.7 ordinary ..  3.9 random
        double fConson   = clamp((s.maxConsonantRun - 3) / 3.0);    //     3 ordinary ..   6 random
        double fVowel    = clamp((0.32 - s.vowelRatio) / 0.24);     //  a shortage of vowels
        double fDigit    = clamp((s.digitRatio - 0.15) / 0.30);     //  hex-looking labels

        s.value = 100 * (0.44 * fBigram + 0.18 * fEntropy + 0.14 * fConson
                       + 0.10 * fVowel  + 0.14 * fDigit);

        // a long label makes every signal more reliable; a short one less
        if (label.length() >= 12) s.value *= 1.06;
        else if (label.length() <= 7) s.value *= 0.88;
        s.value = Math.max(0, Math.min(100, s.value));

        s.verdict = s.value >= LIKELY ? "likely-dga"
                  : s.value >= SUSPICIOUS ? "suspicious" : "ordinary";
        return s;
    }

    private static double clamp(double x) { return Math.max(0, Math.min(1, x)); }

    // =====================================================================
    //  The second signal: a burst of names that do not exist
    // =====================================================================
    /**
     * Scoring one name can only go so far - a short random label sometimes
     * reads as pronounceable. The behaviour gives it away instead. A DGA
     * tries hundreds of names a day and nearly all of them are unregistered,
     * so the infected host produces a stream of NXDOMAIN answers that an
     * ordinary machine never produces. Watching that rate per client catches
     * what the per-name score misses, and the two together are far stronger
     * than either alone.
     */
    public static class Burst {
        private final Map<String, Deque<long[]>> seen = new HashMap<>();   // client -> (time, dga?)
        private final long windowMs;
        private final int nxThreshold;

        public Burst(long windowMs, int nxThreshold) {
            this.windowMs = windowMs;
            this.nxThreshold = nxThreshold;
        }

        /**
         * Key by address only, never by source port. A client that rotates
         * its source port every query - which a resolver's own queries do by
         * design, and malware may too - would otherwise look like hundreds of
         * separate hosts that each failed once.
         */
        static String host(String client) {
            if (client == null) return "?";
            if (client.startsWith("[")) {                       // [::1]:1234
                int i = client.indexOf(']');
                return i > 0 ? client.substring(0, i + 1) : client;
            }
            int i = client.lastIndexOf(':');
            if (i > 0 && client.indexOf(':') == i) return client.substring(0, i);
            return client;                                       // bare IPv6, no port
        }

        /** Record one NXDOMAIN for a client and return the count in the window. */
        public synchronized int nxdomain(String clientRaw, boolean lookedGenerated) {
            String client = host(clientRaw);
            long now = System.currentTimeMillis();
            Deque<long[]> q = seen.computeIfAbsent(client, k -> new ArrayDeque<>());
            q.addLast(new long[] { now, lookedGenerated ? 1 : 0 });
            while (!q.isEmpty() && now - q.peekFirst()[0] > windowMs) q.removeFirst();
            return q.size();
        }

        public synchronized int count(String clientRaw) {
            String client = host(clientRaw);
            Deque<long[]> q = seen.get(client);
            if (q == null) return 0;
            long now = System.currentTimeMillis();
            while (!q.isEmpty() && now - q.peekFirst()[0] > windowMs) q.removeFirst();
            return q.size();
        }

        /** How many of this client's recent failures also looked generated. */
        public synchronized int suspiciousCount(String clientRaw) {
            Deque<long[]> q = seen.get(host(clientRaw));
            if (q == null) return 0;
            int n = 0;
            for (long[] e : q) if (e[1] == 1) n++;
            return n;
        }

        public synchronized boolean alarming(String clientRaw) {
            String client = host(clientRaw);
            return count(client) >= nxThreshold && suspiciousCount(client) >= nxThreshold / 2;
        }

        public synchronized List<Map<String, Object>> report() {
            List<Map<String, Object>> out = new ArrayList<>();
            for (String c : new ArrayList<>(seen.keySet())) {
                int n = count(c);
                if (n == 0) continue;
                out.add(new LinkedHashMap<>(Map.of(
                        "client", c, "nxdomain", n,
                        "suspicious", suspiciousCount(c),
                        "alarming", alarming(c))));
            }
            out.sort((a, b) -> Integer.compare((Integer) b.get("nxdomain"), (Integer) a.get("nxdomain")));
            return out;
        }

        public int threshold() { return nxThreshold; }
        public long window()   { return windowMs; }
    }

    // =====================================================================
    //  Calibration: run the detector over known-good and known-random names
    //  and print the confusion matrix, so the thresholds can be checked.
    //
    //      java -cp out roottrail.Dga
    // =====================================================================
    public static void main(String[] args) throws Exception {
        Dga d = new Dga(new File(args.length > 0 ? args[0] : "model/bigrams.txt"));
        if (!d.loaded) { System.out.println("could not load the bigram model"); return; }

        String[] benign = ("google facebook youtube amazon wikipedia reddit twitter instagram "
            + "linkedin netflix spotify github gitlab stackoverflow cloudflare microsoft "
            + "flipkart paytm phonepe zomato swiggy zerodha groww razorpay hdfcbank icicibank "
            + "bnmit results library portal admissions placements download updates mailserver "
            + "newsletter university engineering bengaluru karnataka timesofindia hindustantimes "
            + "nationalgeographic sciencedirect researchgate springer elsevier archive "
            + "mozilla ubuntu debian fedora kernel apache nginx postgres mongodb").split("\\s+");

        // DGA-style names: a generator draws characters uniformly, which is
        // what gives the class away. No malware algorithm is reproduced here -
        // uniform sampling is the statistical property being tested against.
        Random rng = new Random(42);
        String az = "abcdefghijklmnopqrstuvwxyz", hex = "0123456789abcdef";
        List<String> generated = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            int len = 8 + rng.nextInt(13);
            StringBuilder sb = new StringBuilder();
            String alphabet = (i % 4 == 0) ? hex : az;
            for (int j = 0; j < len; j++) sb.append(alphabet.charAt(rng.nextInt(alphabet.length())));
            generated.add(sb.toString());
        }

        int tp = 0, fn = 0, tn = 0, fp = 0;
        for (String b : benign) { if (d.score(b).value >= SUSPICIOUS) fp++; else tn++; }
        for (String g : generated) { if (d.score(g).value >= SUSPICIOUS) tp++; else fn++; }

        System.out.println();
        System.out.println("  DGA detector calibration   (threshold: suspicious >= " + (int) SUSPICIOUS
                + ", likely >= " + (int) LIKELY + ")");
        System.out.println("  " + "-".repeat(74));
        System.out.printf("  %-28s %6s %8s%n", "", "flagged", "clean");
        System.out.printf("  %-28s %6d %8d%n", "generated names (" + generated.size() + ")", tp, fn);
        System.out.printf("  %-28s %6d %8d%n", "real names (" + benign.length + ")", fp, tn);
        System.out.println("  " + "-".repeat(74));
        double recall = 100.0 * tp / (tp + fn), fpr = 100.0 * fp / (fp + tn);
        double precision = tp + fp == 0 ? 0 : 100.0 * tp / (tp + fp);
        System.out.printf("  detection rate %.1f%%   false-positive rate %.1f%%   precision %.1f%%%n",
                recall, fpr, precision);
        System.out.println();

        System.out.println("  threshold sweep");
        System.out.println("  " + "-".repeat(74));
        System.out.printf("  %10s %14s %20s %12s%n", "threshold", "detection %", "false-positive %", "precision %");
        for (int t = 30; t <= 85; t += 5) {
            int a = 0, b = 0;
            for (String g : generated) if (d.score(g).value >= t) a++;
            for (String x : benign)    if (d.score(x).value >= t) b++;
            System.out.printf("  %10d %14.1f %20.1f %12s%s%n", t,
                    100.0 * a / generated.size(), 100.0 * b / benign.length,
                    a + b == 0 ? "-" : String.format("%.1f", 100.0 * a / (a + b)),
                    t == (int) SUSPICIOUS ? "   <- chosen" : "");
        }
        System.out.println();

        System.out.println("  examples");
        System.out.println("  " + "-".repeat(74));
        System.out.printf("  %-24s %7s  %8s %8s %5s  %s%n",
                "label", "score", "bigram", "entropy", "cons", "verdict");
        for (String x : new String[] { "google", "bnmit", "results", "stackoverflow", "placements",
                                        "kqxvbmzpwlrt", "xjdhqpwmzkvb", "a7f3e9b2c1d8e4f6",
                                        "zzpqwxkvmjhgfd", "wikipedia" }) {
            Score s = d.score(x);
            System.out.printf("  %-24s %7.1f  %8.2f %8.2f %5d  %s%n",
                    s.label, s.value, s.bigram, s.entropy, s.maxConsonantRun, s.verdict);
        }
        System.out.println();
    }
}
