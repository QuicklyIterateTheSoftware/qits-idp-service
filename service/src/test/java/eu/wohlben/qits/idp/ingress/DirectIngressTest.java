package eu.wohlben.qits.idp.ingress;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.idp.control.Sessions;
import eu.wohlben.qits.idp.control.Users;
import eu.wohlben.qits.idp.entity.IdpUser;
import eu.wohlben.qits.idp.entity.IdpUserRole;
import eu.wohlben.qits.idp.persistence.IdpUserRepository;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.eclipse.microprofile.config.ConfigProvider;
import org.junit.jupiter.api.Test;

/**
 * idp with {@code tls: wildcard} (qits-3260): TLS on 443 from the certificate the deployer hands
 * over, and CORS, while every answer stays what it was behind the edge, on the plain port and on the
 * TLS port. The library's gate stays off: idp judges its own credentials, and its anonymous paths
 * stay anonymous.
 */
@QuarkusTest
@TestProfile(DirectIngressProfile.class)
class DirectIngressTest {

  private static final String HOST = DirectIngressProfile.HOST;

  /** The landing app on the domain, and its callback (SpaOAuthTest). */
  private static final String LANDING = "https://qits." + DirectIngressProfile.DOMAIN;

  private static final String LOOPBACK = "http://localhost:4200";

  private static final String VERIFIER =
      "ingress-verifier-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

  @TestHTTPResource(value = "/", tls = true)
  URL tls;

  @Inject IdpUserRepository users;

  @Inject Sessions sessions;

  @Test
  void tlsAndCorsAreOnAndTheGateStaysOff() {
    var config = ConfigProvider.getConfig();
    assertFalse(config.getValue("qits.ingress.auth.enabled", Boolean.class));
    assertTrue(config.getValue("qits.ingress.cors.enabled", Boolean.class));
    assertEquals(
        "qits-wildcard", config.getValue("quarkus.http.tls-configuration-name", String.class));
    assertEquals(HOST, config.getValue("qits.ingress.hosts", String.class));
  }

  /** These calls are a script's, not a page's: no default page Origin (PlatformPageOrigin). */
  @org.junit.jupiter.api.BeforeEach
  void asAScript() {
    eu.wohlben.qits.idp.support.PlatformPageOrigin.without();
  }

  @Test
  void thePlainPortAnswersAsBefore() {
    IdpSurface.answersAsBehindTheEdge(() -> given());
  }

  @Test
  void theTlsPortAnswersAsBefore() {
    IdpSurface.answersAsBehindTheEdge(this::overTls);
  }

  @Test
  void theTlsPortServesTheHandedOverCertificate() throws Exception {
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(null, new TrustManager[] {new TrustAll()}, null);
    try (SSLSocket socket =
        (SSLSocket) context.getSocketFactory().createSocket(tls.getHost(), tls.getPort())) {
      SSLParameters parameters = socket.getSSLParameters();
      parameters.setServerNames(List.of(new SNIHostName(HOST)));
      socket.setSSLParameters(parameters);
      socket.startHandshake();
      X509Certificate served = (X509Certificate) socket.getSession().getPeerCertificates()[0];
      assertEquals("CN=*.qits.wohlben.eu", served.getSubjectX500Principal().getName());
    }
  }

  @Test
  void aTlsRequestForAnotherNameIs421AndThePlainPortIsNotChecked() {
    overTls(HOST).get("/idp/jwks").then().statusCode(200);
    overTls("projects.qits." + DirectIngressProfile.DOMAIN)
        .get("/idp/jwks")
        .then()
        .statusCode(421);
    given()
        .header("Host", "projects.qits." + DirectIngressProfile.DOMAIN)
        .get("/idp/jwks")
        .then()
        .statusCode(200);
  }

  @Test
  void aPreflightFromTheLandingPageIsAnsweredWithCredentials() {
    overTls()
        .header("Origin", LANDING)
        .header("Access-Control-Request-Method", "POST")
        .header("Access-Control-Request-Headers", "content-type")
        .options("/idp/token")
        .then()
        .statusCode(204)
        .header("Access-Control-Allow-Origin", LANDING)
        .header("Access-Control-Allow-Credentials", "true")
        .header("Access-Control-Allow-Methods", "POST")
        .header("Access-Control-Allow-Headers", containsString("content-type"));
  }

  @Test
  void aPreflightFromALoopbackPageIsAnsweredWithoutCredentials() {
    overTls()
        .header("Origin", LOOPBACK)
        .header("Access-Control-Request-Method", "POST")
        .options("/idp/token")
        .then()
        .statusCode(204)
        .header("Access-Control-Allow-Origin", LOOPBACK)
        .header("Access-Control-Allow-Credentials", nullValue());
  }

  @Test
  void aForeignPageGetsNoCorsHeaders() {
    overTls()
        .header("Origin", "https://example.org")
        .get("/idp/.well-known/openid-configuration")
        .then()
        .statusCode(200)
        .header("Access-Control-Allow-Origin", nullValue())
        .header("Vary", containsString("Origin"));
  }

  /** PKCE sign-in from the landing app, straight to idp on TLS (the refinement's done-when). */
  @Test
  void thePkceSignInFromTheLandingPageWorksDirectly() {
    signsIn("qits-spa", LANDING + "/auth/callback", LANDING, true);
  }

  /** The same from a loopback page: `ng serve` of the landing app. */
  @Test
  void thePkceSignInFromALoopbackPageWorksDirectly() {
    signsIn(IdpSurface.LOOPBACK_CLIENT, IdpSurface.LOOPBACK_CALLBACK, LOOPBACK, false);
  }

  private void signsIn(String client, String callback, String origin, boolean credentials) {
    Sessions.Opened session = signedInSession();
    Response approved =
        overTls()
            .redirects()
            .follow(false)
            .cookie("qits-session", session.token())
            .queryParam("response_type", "code")
            .queryParam("client_id", client)
            .queryParam("redirect_uri", callback)
            .queryParam("code_challenge", challenge(VERIFIER))
            .queryParam("code_challenge_method", "S256")
            .queryParam("state", "s")
            .get("/idp/authorize");
    approved.then().statusCode(303);
    String location = approved.getHeader("Location");
    assertTrue(location.startsWith(callback + "?"), location);
    String code = param(location, "code");

    overTls()
        .header("Origin", origin)
        .contentType(ContentType.URLENC)
        .formParam("grant_type", "authorization_code")
        .formParam("client_id", client)
        .formParam("code", code)
        .formParam("redirect_uri", callback)
        .formParam("code_verifier", VERIFIER)
        .post("/idp/token")
        .then()
        .statusCode(200)
        .body("token_type", equalTo("Bearer"))
        .body("access_token", notNullValue())
        .header("Access-Control-Allow-Origin", origin)
        .header("Access-Control-Allow-Credentials", credentials ? equalTo("true") : nullValue());
  }

  private RequestSpecification overTls() {
    return overTls(HOST);
  }

  /** A request to the TLS port that names {@code host}, as a client that resolved it would. */
  private RequestSpecification overTls(String host) {
    return given()
        .relaxedHTTPSValidation()
        .baseUri("https://" + tls.getHost())
        .port(tls.getPort())
        .header("Host", host);
  }

  private Sessions.Opened signedInSession() {
    UUID id = UUID.randomUUID();
    String username = "ingress-" + id;
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              IdpUser row = new IdpUser();
              row.id = id;
              row.username = username;
              row.createdAt = Instant.now();
              users.persist(row);
              IdpUserRole role = new IdpUserRole();
              role.userId = id;
              role.role = "qits:admin";
              role.createdAt = Instant.now();
              role.persist();
            });
    return sessions.open(new Users.Account(id, username, List.of("qits:admin")));
  }

  private static String challenge(String verifier) {
    try {
      return Base64.getUrlEncoder()
          .withoutPadding()
          .encodeToString(
              MessageDigest.getInstance("SHA-256")
                  .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
    } catch (Exception impossible) {
      throw new AssertionError(impossible);
    }
  }

  private static String param(String location, String name) {
    String query = location.substring(location.indexOf('?') + 1);
    for (String pair : query.split("&")) {
      int equals = pair.indexOf('=');
      if (equals > 0 && pair.substring(0, equals).equals(name)) {
        return URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8);
      }
    }
    throw new AssertionError("no " + name + " in " + location);
  }

  /** The test certificate is self-signed; what is checked is that it is the one handed over. */
  private static final class TrustAll implements X509TrustManager {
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
