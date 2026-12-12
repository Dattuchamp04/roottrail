package roottrail;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.security.KeyStore;
import javax.net.ssl.*;

/**
 * The TLS certificate the encrypted transports use.
 *
 * DoT and DoH both run over TLS, which needs a certificate. A real resolver
 * uses one signed by a public CA and clients check the name against it.
 * There is no CA here, so a self-signed certificate is generated once into
 * ./dnssec/roottrail.p12 and clients are told to trust that file - which is
 * exactly what DoT's "strict privacy profile" allows when the certificate
 * is pinned out of band.
 *
 * Generating it needs keytool, which ships with the JDK. If keytool is not
 * on the PATH the encrypted listeners simply do not start, and plain UDP
 * and TCP carry on as before.
 */
public final class Crypto {

    public static final String KEYSTORE = "dnssec/roottrail.p12";
    public static final char[] PASSWORD = "roottrail".toCharArray();

    /** Create the keystore if it is not there yet. Returns false if we could not. */
    public static boolean ensureKeystore() {
        File ks = new File(KEYSTORE);
        if (ks.exists()) return true;
        ks.getParentFile().mkdirs();
        try {
            String javaHome = System.getProperty("java.home");
            String keytool = new File(javaHome, "bin/keytool").exists()
                    ? new File(javaHome, "bin/keytool").getAbsolutePath() : "keytool";
            ProcessBuilder pb = new ProcessBuilder(keytool,
                    "-genkeypair", "-alias", "roottrail",
                    "-keyalg", "RSA", "-keysize", "2048",
                    "-sigalg", "SHA256withRSA",
                    "-validity", "3650",
                    "-storetype", "PKCS12",
                    "-keystore", ks.getAbsolutePath(),
                    "-storepass", new String(PASSWORD),
                    "-dname", "CN=roottrail.local, OU=CSE, O=BNMIT, L=Bengaluru, C=IN",
                    "-ext", "SAN=dns:roottrail.local,dns:localhost,ip:127.0.0.1");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            p.getInputStream().readAllBytes();
            return p.waitFor() == 0 && ks.exists();
        } catch (Exception e) {
            return false;
        }
    }

    /** A server-side TLS context backed by that certificate. */
    public static SSLContext serverContext() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(new File(KEYSTORE).toPath())) {
            ks.load(in, PASSWORD);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PASSWORD);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, null);
        return ctx;
    }

    /** A client-side context that trusts exactly this certificate, and nothing else. */
    public static SSLContext clientContext() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(new File(KEYSTORE).toPath())) {
            ks.load(in, PASSWORD);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, tmf.getTrustManagers(), null);
        return ctx;
    }

    /** Export the certificate on its own, for tools such as curl --cacert. */
    public static void exportPem(File out) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(new File(KEYSTORE).toPath())) { ks.load(in, PASSWORD); }
        byte[] der = ks.getCertificate("roottrail").getEncoded();
        String b64 = java.util.Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der);
        try (FileOutputStream f = new FileOutputStream(out)) {
            f.write(("-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n").getBytes());
        }
    }

    private Crypto() {}
}
