package eu.wohlben.qits.idp.api;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.idp.support.PlatformPageOrigin;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import io.vertx.core.json.JsonObject;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * qits-3523, tenth review: the idp checks where a browser write comes from, reads the session
 * cookie strictly, and answers CORS only for private application hosts. The library's gate is off
 * in the idp, so this is the only check.
 */
@QuarkusTest
@TestProfile(BrowserOriginGateTest.PublicDomain.class)
public class BrowserOriginGateTest {

  private static final String EDGE = "test-broad";
  private static final String EDGE_SECRET = "test-broad-secret";

  private static final String DOOR = "https://qits.wohlben.eu";

  /** Pages that are no private application host. */
  private static final List<String> FOREIGN =
      List.of(
          "https://public.qits.wohlben.eu",
          "https://wohlben.eu",
          "https://node.wohlben.eu",
          "https://evil.example",
          "https://ci.dev.qits.wohlben.eu",
          "https://ci.qits.wohlben.eu:8443",
          "https://ci.qits.wohlben.eu:",
          "http://ci.qits.wohlben.eu",
          "null");

  public static class PublicDomain implements QuarkusTestProfile {
    @Override
    public Map<String, String> getConfigOverrides() {
      return Map.of("QITS_DOMAIN", "wohlben.eu", "qits.ingress.cors.enabled", "true");
    }
  }

  @BeforeEach
  void noDefaultOrigin() {
    PlatformPageOrigin.without();
  }

  @Test
  public void aCookieWriteFromAnotherPageIsRefused() {
    String session = registerWithPassword();
    for (String origin : FOREIGN) {
      password(given().header("Origin", origin), session).then().statusCode(403);
    }
    // No Origin and no Referer: a browser always sends one, so a cookie write without is refused.
    password(given(), session).then().statusCode(403);
    // A Referer from another page counts like an Origin.
    password(given().header("Referer", "https://public.qits.wohlben.eu/x"), session)
        .then()
        .statusCode(403);
  }

  @Test
  public void aCookieWriteFromAPrivateApplicationHostPasses() {
    String session = registerWithPassword();
    password(given().header("Origin", DOOR), session).then().statusCode(204);
    password(given().header("Origin", "https://projects.qits.wohlben.eu"), session)
        .then()
        .statusCode(204);
    password(given().header("Referer", "https://idp.qits.wohlben.eu/idp/account"), session)
        .then()
        .statusCode(204);
  }

  @Test
  public void theLoginEndpointsTakeTheSameRule() {
    for (String path :
        List.of(
            "/idp/api/auth/login",
            "/idp/api/auth/login-options",
            "/idp/api/auth/register-options",
            "/idp/api/auth/register")) {
      for (String origin : FOREIGN) {
        given()
            .header("Origin", origin)
            .contentType(ContentType.JSON)
            .body("{}")
            .post(path)
            .then()
            .statusCode(403);
      }
    }
    given().header("Origin", "https://public.qits.wohlben.eu").post("/idp/api/auth/resume")
        .then()
        .statusCode(403);
    // From the idp's own page a wrong password is the login's own 401, not the gate's 403.
    login(given().header("Origin", "https://idp.qits.wohlben.eu"), "nobody", "wrong")
        .then()
        .statusCode(401);
  }

  @Test
  public void aCallerWithoutBrowserCookiesAndWithoutOriginPasses() {
    // The CLI's `qits users register` sends the register token in the body, no Authorization,
    // no cookie and no Origin.
    Response registered =
        given()
            .contentType(ContentType.JSON)
            .body(
                new JsonObject()
                    .put("username", "user-" + UUID.randomUUID())
                    .put("token", mintToken(given()))
                    .encode())
            .post("/idp/api/auth/register");
    registered.then().statusCode(200);
    login(given(), "nobody", "wrong").then().statusCode(401);
  }

  @Test
  public void aBearerOrBasicCallerIsUntouched() {
    // Basic, no Origin: the bootstrap's register-token mint.
    mintToken(given());
    // Basic with a foreign Origin and no browser cookie: still a machine caller.
    mintToken(given().header("Origin", "https://public.qits.wohlben.eu"));
    // With a browser cookie as well, the Origin rule applies.
    String session = registerWithPassword();
    given()
        .header("Authorization", basic(EDGE, EDGE_SECRET))
        .header("Origin", "https://public.qits.wohlben.eu")
        .cookie(SessionCookie.NAME, session)
        .post("/idp/api/register-tokens")
        .then()
        .statusCode(403);
  }

  @Test
  public void noSpellingOfThePathSlipsPastTheGate() {
    String session = registerWithPassword();
    for (String path :
        List.of(
            "/idp/api/auth/password",
            "/idp/api/auth/password;x=1",
            "/idp/api/auth;x=1/password",
            "/idp//api/auth/password",
            "//idp/api/auth/password",
            "/IDP/api/auth/password",
            "/idp/API/auth/password",
            "/idp/api/auth/password/",
            "/idp/./api/auth/password",
            "/idp/api/auth/%70assword",
            "/elsewhere")) {
      for (String method : List.of("POST", "PUT", "PATCH", "DELETE", "PROPFIND")) {
        Response r =
            given()
                .urlEncodingEnabled(false)
                .header("Origin", "https://public.qits.wohlben.eu")
                .cookie(SessionCookie.NAME, session)
                .contentType(ContentType.JSON)
                .body("{\"password\":\"x\"}")
                .request(method, path);
        assertEquals(403, r.statusCode(), method + " " + path);
      }
    }
  }

  @Test
  public void theTokenEndpointTakesTheRuleByCredential() {
    // A code or client credentials in the body, no cookie: from a foreign page refused, from a
    // script (no Origin) and from a loopback page (ng serve) it reaches the token endpoint.
    given()
        .header("Origin", "https://public.qits.wohlben.eu")
        .formParam("grant_type", "authorization_code")
        .post("/idp/token")
        .then()
        .statusCode(403);
    for (RequestSpecification spec :
        List.of(given(), given().header("Origin", "http://localhost:4200"), given().header("Origin", DOOR))) {
      int status = spec.formParam("grant_type", "authorization_code").post("/idp/token").statusCode();
      assertTrue(status == 400 || status == 401, "token endpoint answered " + status);
    }
    // A loopback page with the session cookie is refused: loopback pages hold no session.
    String session = registerWithPassword();
    password(given().header("Origin", "http://localhost:4200"), session).then().statusCode(403);
    // An Origin that cannot be read is no page: refused.
    given().header("Origin", "null").formParam("grant_type", "x").post("/idp/token").then().statusCode(403);
    given().header("Referer", "::not a uri").formParam("grant_type", "x").post("/idp/token")
        .then()
        .statusCode(403);
  }

  @Test
  public void readsAreNotChecked() {
    given().header("Origin", "https://public.qits.wohlben.eu").get("/idp/q/health/ready")
        .then()
        .statusCode(200);
    given().header("Origin", "https://public.qits.wohlben.eu").get("/idp/.well-known/openid-configuration")
        .then()
        .statusCode(200);
  }

  @Test
  public void twoSessionCookiesAreNoSession() {
    String session = registerWithPassword();
    String other = registerWithPassword();
    for (String header :
        List.of(
            "qits-session=" + session + "; ,qits-session=" + other,
            "qits-session=" + session + "; x=1,qits-session=" + other,
            "qits-session=" + session + ", qits-session=" + other,
            "qits-session=" + other + "; qits-session=" + session,
            "qits-session=" + session + "; QITS-SESSION=" + other)) {
      given()
          .header("Origin", DOOR)
          .header("Cookie", header)
          .contentType(ContentType.JSON)
          .body(new JsonObject().put("password", "q").encode())
          .post("/idp/api/auth/password")
          .then()
          .statusCode(401);
    }
    given()
        .header("Origin", DOOR)
        .header("Cookie", "x=1; qits-session=" + session)
        .contentType(ContentType.JSON)
        .body(new JsonObject().put("password", "q").encode())
        .post("/idp/api/auth/password")
        .then()
        .statusCode(204);
  }

  @Test
  public void corsAnswersOnlyPrivateApplicationHostsAndLoopback() {
    for (String origin : FOREIGN) {
      Response preflight =
          given()
              .header("Origin", origin)
              .header("Access-Control-Request-Method", "POST")
              .options("/idp/api/auth/password");
      assertNull(preflight.getHeader("Access-Control-Allow-Origin"), origin);
      assertNull(preflight.getHeader("Access-Control-Allow-Credentials"), origin);
      Response read = given().header("Origin", origin).get("/idp/api/auth/return-location");
      assertNull(read.getHeader("Access-Control-Allow-Origin"), origin);
    }
    // The landing page (the door) and every application page call idp cross-origin with the
    // cookie: the JSON POST preflight passes, and the answer allows credentials.
    for (String page : List.of(DOOR, "https://projects.qits.wohlben.eu")) {
      Response preflight =
          given()
              .header("Origin", page)
              .header("Access-Control-Request-Method", "POST")
              .header("Access-Control-Request-Headers", "content-type")
              .options("/idp/api/auth/password");
      assertEquals(page, preflight.getHeader("Access-Control-Allow-Origin"), page);
      assertEquals("true", preflight.getHeader("Access-Control-Allow-Credentials"), page);
      assertTrue(
          preflight.getHeader("Access-Control-Allow-Methods").contains("POST"), page);
      assertTrue(
          preflight.getHeader("Access-Control-Allow-Headers").toLowerCase().contains("content-type"),
          page);
      String session = registerWithPassword();
      Response write = password(given().header("Origin", page), session);
      write.then().statusCode(204);
      assertEquals(page, write.getHeader("Access-Control-Allow-Origin"), page);
      assertEquals("true", write.getHeader("Access-Control-Allow-Credentials"), page);
    }
  }

  // --- helpers ----------------------------------------------------------------------------------

  private static Response password(RequestSpecification spec, String session) {
    return spec.cookie(SessionCookie.NAME, session)
        .contentType(ContentType.JSON)
        .body(new JsonObject().put("password", "q-" + UUID.randomUUID()).encode())
        .post("/idp/api/auth/password");
  }

  private static Response login(RequestSpecification spec, String username, String password) {
    return spec.contentType(ContentType.JSON)
        .body(new JsonObject().put("username", username).put("password", password).encode())
        .post("/idp/api/auth/login");
  }

  private static String mintToken(RequestSpecification spec) {
    return spec.header("Authorization", basic(EDGE, EDGE_SECRET))
        .post("/idp/api/register-tokens")
        .then()
        .statusCode(201)
        .extract()
        .path("token");
  }

  /** A fresh account's session, registered from the door. */
  private static String registerWithPassword() {
    Response registered =
        given()
            .header("Origin", DOOR)
            .contentType(ContentType.JSON)
            .body(
                new JsonObject()
                    .put("username", "user-" + UUID.randomUUID())
                    .put("token", mintToken(given()))
                    .encode())
            .post("/idp/api/auth/register");
    registered.then().statusCode(200);
    String line =
        registered.getHeaders().getValues("Set-Cookie").stream()
            .filter(l -> l.startsWith(SessionCookie.NAME + "="))
            .findFirst()
            .orElseThrow();
    return line.substring((SessionCookie.NAME + "=").length(), line.indexOf(';'));
  }

  private static String basic(String clientId, String secret) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }
}
