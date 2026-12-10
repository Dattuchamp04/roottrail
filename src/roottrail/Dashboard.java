package roottrail;

import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.Executors;

/** Tiny built-in web dashboard (JDK HttpServer, no external dependencies). */
public class Dashboard {

    public static void start(Resolver r, int port) throws IOException {
        HttpServer h = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        h.setExecutor(Executors.newFixedThreadPool(4));

        h.createContext("/", ex -> {
            send(ex, 200, "text/html; charset=utf-8", page());
        });

        h.createContext("/api/stats", ex -> {
            Map<String, Object> m = r.stats.snapshot();
            m.put("mode", Net.mode);
            m.put("upstream", r.upstream.get());
            m.put("tcpFallbacks", r.tcpFallbacks.get());
            m.put("spoofDropped", r.spoofDropped.get());
            m.put("cacheSize", r.cache.size());
            m.put("cache", r.cache.snapshot());
            send(ex, 200, "application/json", Json.of(m).getBytes(StandardCharsets.UTF_8));
        });

        h.createContext("/api/resolve", ex -> {
            Map<String, String> q = params(ex.getRequestURI().getRawQuery());
            String name = q.getOrDefault("name", "www.bnmit.in");
            int type = RRType.parse(q.getOrDefault("type", "A"));
            if (type < 0) type = RRType.A;
            long t0 = System.nanoTime();
            Resolver.Result res = r.resolve(name, type);
            double ms = (System.nanoTime() - t0) / 1e6;
            r.stats.record("dashboard", DnsMessage.norm(name), RRType.name(type), res, ms, "http", false);
            if (r.verbose) r.log("dashboard", "http", new DnsMessage.Question(DnsMessage.norm(name), type, 1), res, ms, false);
            Map<String, Object> m = new LinkedHashMap<>(r.stats.snapshot());
            Object latest = ((List<?>) m.get("recent")).get(0);
            send(ex, 200, "application/json", Json.of(latest).getBytes(StandardCharsets.UTF_8));
        });

        h.createContext("/api/flush", ex -> {
            r.cache.flush();
            System.out.println(Resolver.c("33") + "  ** cache flushed from dashboard **" + Resolver.c("0") + "\n");
            send(ex, 200, "application/json", "{\"ok\":true}".getBytes());
        });

        h.start();
    }

    /** dashboard.html from the classpath, or from disk when run straight from an IDE. */
    private static byte[] page() throws IOException {
        try (InputStream in = Dashboard.class.getResourceAsStream("/dashboard.html")) {
            if (in != null) return in.readAllBytes();
        }
        for (String f : new String[]{"src/dashboard.html", "resources/dashboard.html", "dashboard.html"})
            if (new File(f).exists()) return java.nio.file.Files.readAllBytes(new File(f).toPath());
        return "<h1>dashboard.html not found</h1>".getBytes();
    }

    private static Map<String, String> params(String raw) {
        Map<String, String> m = new HashMap<>();
        if (raw == null) return m;
        for (String kv : raw.split("&")) {
            String[] p = kv.split("=", 2);
            if (p.length == 2) m.put(URLDecoder.decode(p[0], StandardCharsets.UTF_8),
                                     URLDecoder.decode(p[1], StandardCharsets.UTF_8));
        }
        return m;
    }

    private static void send(HttpExchange ex, int code, String type, byte[] body) throws IOException {
        ex.getResponseHeaders().set("Content-Type", type);
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(code, body.length);
        try (OutputStream o = ex.getResponseBody()) { o.write(body); }
    }
}
