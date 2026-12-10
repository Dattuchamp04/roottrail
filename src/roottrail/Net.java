package roottrail;

import java.io.File;
import java.net.*;
import java.nio.file.Files;

/**
 * Maps a name-server IP address to the socket we actually talk to.
 *
 *  multi-ip : every simulated server owns its own loopback address
 *             (127.0.0.10, 127.0.0.20 ...) on a shared port, exactly like
 *             real name servers each own a public IP on port 53.
 *  portmap  : fallback for hosts that only allow 127.0.0.1;
 *             127.0.0.N is mapped to 127.0.0.1:(5300+N).
 *  internet : real root servers on UDP/TCP 53.
 */
public final class Net {
    public static String mode = "multi-ip";
    public static final int AUTH_PORT = 5300;
    public static final File MODE_FILE = new File("netmode.txt");

    public static InetSocketAddress endpoint(String ip) {
        try {
            return switch (mode) {
                case "internet" -> new InetSocketAddress(InetAddress.getByName(ip), 53);
                case "portmap"  -> new InetSocketAddress(InetAddress.getByName("127.0.0.1"),
                                        AUTH_PORT + Integer.parseInt(ip.substring(ip.lastIndexOf('.') + 1)));
                default         -> new InetSocketAddress(InetAddress.getByName(ip), AUTH_PORT);
            };
        } catch (UnknownHostException e) { throw new RuntimeException(e); }
    }

    /** Can this host bind 127.0.0.x addresses other than 127.0.0.1? */
    public static boolean multiIpSupported() {
        try (DatagramSocket s = new DatagramSocket(new InetSocketAddress("127.0.0.77", 0))) {
            return true;
        } catch (Exception e) { return false; }
    }

    /** Every process on the same machine reaches the same answer, so no shared file is needed. */
    public static void detect() { mode = multiIpSupported() ? "multi-ip" : "portmap"; }

    public static void loadModeFile() { detect(); }

    public static void saveModeFile() {
        try { Files.writeString(MODE_FILE.toPath(), mode); } catch (Exception ignored) { }
    }

    private Net() {}
}
