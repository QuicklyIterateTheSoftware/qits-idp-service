package eu.wohlben.qits.idp.ingress;

import java.io.StringWriter;
import java.math.BigInteger;
import java.net.InetAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * A root CA for the tests, standing in for a public root (Let's Encrypt): the certificates the
 * deployer's files and the fake qits-certificates hand over chain to it, and so does the fake's own
 * server certificate. {@link DirectIngressProfile} has qits-certificates-client trust it.
 */
public final class TestCa {

  private TestCa() {}

  static final KeyPair KEYS = keys();

  static final X509Certificate ROOT = root();

  /** A certificate and its key, both PEM. */
  record Issued(BigInteger serial, X509Certificate certificate, KeyPair keys, String chainPem, String keyPem) {
    String serialHex() {
      return serial.toString(16);
    }
  }

  /** A leaf for these DNS names (and 127.0.0.1), valid from yesterday for {@code days}. */
  static Issued issue(long serial, int days, String... names) {
    try {
      KeyPair keys = keys();
      Instant now = Instant.now();
      GeneralName[] alternatives = new GeneralName[names.length + 1];
      for (int i = 0; i < names.length; i++) {
        alternatives[i] = new GeneralName(GeneralName.dNSName, names[i]);
      }
      alternatives[names.length] =
          new GeneralName(GeneralName.iPAddress, InetAddress.getLoopbackAddress().getHostAddress());
      BigInteger number = BigInteger.valueOf(serial);
      X509Certificate certificate =
          new JcaX509CertificateConverter()
              .getCertificate(
                  new JcaX509v3CertificateBuilder(
                          new X500Name("CN=qits test root"),
                          number,
                          Date.from(now.minus(Duration.ofDays(1))),
                          Date.from(now.plus(Duration.ofDays(days))),
                          new X500Name("CN=" + names[0]),
                          keys.getPublic())
                      .addExtension(Extension.subjectAlternativeName, false, new GeneralNames(alternatives))
                      .build(new JcaContentSignerBuilder("SHA256withECDSA").build(KEYS.getPrivate())));
      return new Issued(number, certificate, keys, pem(certificate), pem(keys));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /** A leaf for these DNS names, valid from {@code from} until {@code until}. */
  static Issued issue(long serial, Instant from, Instant until, String... names) {
    return sign(serial, from, until, "CN=qits test root", KEYS, names);
  }

  /** A self-signed leaf, as the edges' placeholder: it chains to nothing. */
  static Issued selfSigned(long serial, String... names) {
    Instant now = Instant.now();
    return sign(serial, now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(30)), null, null, names);
  }

  /** A CA nobody here trusts: the platform CA while idp does not know the anchors yet. */
  static final KeyPair PLATFORM_KEYS = keys();

  /** A leaf from the platform CA, as qits-certificates' temporary certificate. */
  static Issued temporary(long serial, String... names) {
    Instant now = Instant.now();
    return sign(serial, now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(14)), "CN=qits platform CA", PLATFORM_KEYS, names);
  }

  /** Signs a leaf; with no issuer it signs itself. */
  private static Issued sign(
      long serial, Instant from, Instant until, String issuer, KeyPair issuerKeys, String... names) {
    try {
      KeyPair keys = keys();
      GeneralName[] alternatives = new GeneralName[names.length];
      for (int i = 0; i < names.length; i++) {
        alternatives[i] = new GeneralName(GeneralName.dNSName, names[i]);
      }
      BigInteger number = BigInteger.valueOf(serial);
      X509Certificate certificate =
          new JcaX509CertificateConverter()
              .getCertificate(
                  new JcaX509v3CertificateBuilder(
                          new X500Name(issuer == null ? "CN=" + names[0] : issuer),
                          number,
                          Date.from(from),
                          Date.from(until),
                          new X500Name("CN=" + names[0]),
                          keys.getPublic())
                      .addExtension(Extension.subjectAlternativeName, false, new GeneralNames(alternatives))
                      .build(
                          new JcaContentSignerBuilder("SHA256withECDSA")
                              .build((issuerKeys == null ? keys : issuerKeys).getPrivate())));
      return new Issued(number, certificate, keys, pem(certificate), pem(keys));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /** A server context presenting {@code issued}. */
  static SSLContext server(Issued issued) throws Exception {
    KeyStore store = KeyStore.getInstance("PKCS12");
    store.load(null, null);
    store.setKeyEntry("server", issued.keys().getPrivate(), new char[0], new X509Certificate[] {issued.certificate()});
    KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    keys.init(store, new char[0]);
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(keys.getKeyManagers(), null, null);
    return context;
  }

  /** A trust manager that trusts this root alone. */
  static X509TrustManager trust() {
    try {
      KeyStore store = KeyStore.getInstance("PKCS12");
      store.load(null, null);
      store.setCertificateEntry("root", ROOT);
      TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      factory.init(store);
      return (X509TrustManager) factory.getTrustManagers()[0];
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static X509Certificate root() {
    try {
      Instant now = Instant.now();
      X500Name name = new X500Name("CN=qits test root");
      return new JcaX509CertificateConverter()
          .getCertificate(
              new JcaX509v3CertificateBuilder(
                      name,
                      BigInteger.valueOf(now.toEpochMilli()),
                      Date.from(now.minus(Duration.ofDays(2))),
                      Date.from(now.plus(Duration.ofDays(365))),
                      name,
                      KEYS.getPublic())
                  .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                  .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
                  .build(new JcaContentSignerBuilder("SHA256withECDSA").build(KEYS.getPrivate())));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static KeyPair keys() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
      generator.initialize(new ECGenParameterSpec("secp256r1"));
      return generator.generateKeyPair();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static String pem(Object object) throws Exception {
    StringWriter out = new StringWriter();
    try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
      writer.writeObject(object);
    }
    return out.toString();
  }
}
