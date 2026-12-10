package eu.wohlben.qits.idp.ingress;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.client.CertificateKind;
import eu.wohlben.qits.certificates.client.PublicCertificateHolder;
import eu.wohlben.qits.ingress.tls.CertificateSource;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import java.math.BigInteger;
import java.net.URL;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.Test;

/**
 * idp with the certificate in memory (qits-3258) when qits-certificates cannot be reached, as on a
 * cold boot, where idp starts first: the start needs only the deployer's files, the fetch fails on
 * the holder's own thread, and idp serves the files' certificate and is ready. The profile leaves
 * the client's URL at its default, a host this test cannot reach.
 */
@QuarkusTest
@TestProfile(DirectIngressProfile.class)
class CertificateWithoutQitsCertificatesTest {

  @Inject PublicCertificateHolder holder;

  @Inject CertificateSource source;

  @TestHTTPResource(value = "/", tls = true)
  URL tls;

  @Test
  void theDeployersCertificateIsServedAndIdpIsReady() throws Exception {
    assertTrue(source instanceof PublicCertificateHolder, source.getClass().getName());
    // Long enough for the first fetches to have failed (retries after 1 s and 2 s).
    Thread.sleep(3500);
    assertTrue(holder.inUse());
    assertEquals(BigInteger.ONE, holder.held().chain().getFirst().getSerialNumber());
    assertEquals(CertificateKind.PUBLIC, holder.held().kind());
    assertEquals(BigInteger.ONE, servedSerial());
    given().get("/idp/q/health/ready").then().statusCode(200);
    // 30 days left: a failing fetch is no risk yet.
    assertTrue(!holder.renewalAtRisk());
  }

  private BigInteger servedSerial() throws Exception {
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
