package eu.wohlben.qits.idp.ingress;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import eu.wohlben.qits.certificates.client.CertificateKind;
import eu.wohlben.qits.certificates.client.PublicCertificateHolder;
import io.quarkus.test.common.http.TestHTTPResource;
import io.restassured.path.json.JsonPath;
import jakarta.inject.Inject;
import java.math.BigInteger;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.Test;

/**
 * idp is the root of every other start, so it becomes ready with any pair the deployer hands it
 * (qits-3258, {@code qits.certificates.client.any-deployer-pair}), while qits-certificates is down.
 * The wellness check says the pair is not trusted. Once a fetch succeeds, the next handshake gets
 * the fetched certificate, with no restart. Each subclass hands over one kind of pair.
 */
abstract class AnyDeployerPairCase {

  /** The certificate qits-certificates holds once it is up. */
  static final long GOOD = 2;

  /** The deployer's serial in every case. */
  static final long DEPLOYED = 1;

  /** The deployer's pair of one kind, and a qits-certificates that answers 503 until told. */
  public static class Resource extends DirectIngressResource {

    static volatile FakeCertificates fake;

    private String pair;

    @Override
    public void init(Map<String, String> initArgs) {
      pair = initArgs.get("pair");
    }

    @Override
    public Map<String, String> start() {
      Map<String, String> values = new HashMap<>(super.start());
      String wildcard = "*.qits." + DirectIngressProfile.DOMAIN;
      Instant now = Instant.now();
      TestCa.Issued deployed =
          switch (pair) {
            case "placeholder" -> TestCa.selfSigned(DEPLOYED, wildcard);
            case "temporary" -> TestCa.temporary(DEPLOYED, wildcard);
            case "expired" ->
                TestCa.issue(DEPLOYED, now.minus(Duration.ofDays(90)), now.minus(Duration.ofDays(1)), wildcard);
            default -> throw new IllegalArgumentException(pair);
          };
      try {
        Files.writeString(Path.of(values.get("QITS_TLS_KEY_FILE")), deployed.keyPem());
        Files.writeString(Path.of(values.get("QITS_TLS_CERT_FILE")), deployed.chainPem());
        fake = FakeCertificates.start(TestCa.issue(GOOD, 40, wildcard));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
      fake.down = true;
      values.put("qits.certificates.client.url", fake.url());
      return values;
    }

    @Override
    public void stop() {
      super.stop();
      if (fake != null) {
        fake.close();
      }
    }
  }

  /** {@link DirectIngressProfile} with the deployer's pair of {@code pair}. */
  public abstract static class Profile extends DirectIngressProfile {

    private final String pair;

    protected Profile(String pair) {
      this.pair = pair;
    }

    @Override
    public List<TestResourceEntry> testResources() {
      return List.of(new TestResourceEntry(Resource.class, Map.of("pair", pair)));
    }
  }

  @Inject PublicCertificateHolder holder;

  @TestHTTPResource(value = "/", tls = true)
  URL tls;

  @Test
  void idpIsReadyWithTheDeployersPair_andTakesTheFetchedOneOnceQitsCertificatesAnswers()
      throws Exception {
    FakeCertificates fake = Resource.fake;
    waitFor("a fetch that failed", () -> !fake.asked.isEmpty());

    assertEquals(BigInteger.valueOf(DEPLOYED), servedSerial(), "the deployer's pair is served");
    assertEquals(CertificateKind.UNTRUSTED, holder.held().kind());
    JsonPath ready = given().get("/idp/q/health/ready").then().statusCode(200).extract().jsonPath();
    assertEquals("UP", status(ready, "public-certificate"));
    JsonPath well = given().get("/idp/q/health/well").then().statusCode(503).extract().jsonPath();
    assertEquals("DOWN", status(well, "public-certificate-held"));

    fake.down = false;
    waitFor("the fetched certificate on a new handshake", () -> BigInteger.valueOf(GOOD).equals(servedSerial()));
    assertEquals(CertificateKind.PUBLIC, holder.held().kind());
    given().get("/idp/q/health/ready").then().statusCode(200);
    well = given().get("/idp/q/health/well").then().statusCode(200).extract().jsonPath();
    assertEquals("UP", status(well, "public-certificate-held"));
  }

  private static String status(JsonPath health, String check) {
    return health.getString("checks.find { it.name == '" + check + "' }.status");
  }

  private static void waitFor(String what, BooleanSupplier done) throws InterruptedException {
    Instant deadline = Instant.now().plus(Duration.ofSeconds(40));
    while (!done.getAsBoolean()) {
      if (Instant.now().isAfter(deadline)) {
        fail("never: " + what);
      }
      Thread.sleep(100);
    }
  }

  /** The serial the TLS listener presents on a new connection. */
  private BigInteger servedSerial() {
    try {
      SSLContext context = SSLContext.getInstance("TLS");
      context.init(null, new TrustManager[] {new AnyServer()}, null);
      try (SSLSocket socket =
          (SSLSocket) context.getSocketFactory().createSocket(tls.getHost(), tls.getPort())) {
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setServerNames(List.of(new SNIHostName(DirectIngressProfile.HOST)));
        socket.setSSLParameters(parameters);
        socket.startHandshake();
        return ((X509Certificate) socket.getSession().getPeerCertificates()[0]).getSerialNumber();
      }
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /** The test reads the certificate the server presents; it does not judge it. */
  private static final class AnyServer implements X509TrustManager {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
