package eu.wohlben.qits.idp.api;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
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
 * The remembered-browser cookie on a public installation (qits-3523, eleventh review): {@code
 * __Host-qits-device}, read only strictly. A planted second value is no device and clears nothing;
 * the old name is never read and is cleared on sight.
 */
@QuarkusTest
@TestProfile(DeviceCookieTest.PublicDomain.class)
public class DeviceCookieTest {

  private static final String EDGE = "test-broad";
  private static final String EDGE_SECRET = "test-broad-secret";
  private static final String DOOR = "https://qits.wohlben.eu";
  private static final String NEW = "__Host-qits-device";
  private static final String OLD = "qits-device";
  private static final String OLD_CLEAR =
      "qits-device=; Path=/idp/api/auth; Max-Age=0; HttpOnly; SameSite=Lax; Secure";

  public static class PublicDomain implements QuarkusTestProfile {
    @Override
    public Map<String, String> getConfigOverrides() {
      return Map.of("QITS_DOMAIN", "wohlben.eu");
    }
  }

  @BeforeEach
  void fromTheDoor() {
    PlatformPageOrigin.without();
  }

  @Test
  public void aRememberedBrowserGetsAHostOnlyPrefixedCookie() {
    Response login = rememberedLogin();
    String line = deviceLine(login);
    assertTrue(
        line.matches(
            "__Host-qits-device=[^;]+; Path=/; Max-Age=\\d+; HttpOnly; SameSite=Lax; Secure"),
        line);
    resume(NEW + "=" + valueOf(line)).then().statusCode(204);
  }

  @Test
  public void aPlantedSecondDeviceCookieIsNoDeviceAndClearsNothing() {
    String victim = valueOf(deviceLine(rememberedLogin()));
    String attacker = valueOf(deviceLine(rememberedLogin()));
    for (String header :
        List.of(
            NEW + "=" + attacker + "; " + NEW + "=" + victim,
            NEW + "=" + victim + "; " + NEW + "=" + attacker,
            NEW + "=" + victim + "; x=1," + NEW + "=" + attacker,
            NEW + "=" + victim + ", " + NEW + "=" + attacker,
            NEW + "=" + victim + "; __HOST-QITS-DEVICE=" + attacker)) {
      Response r = resume(header);
      r.then().statusCode(401);
      assertEquals(List.of(), lines(r, "qits-session="), header);
      assertEquals(List.of(), lines(r, NEW + "="), header + ": the real one must not be cleared");
    }
    // The victim's own device still works afterwards.
    resume(NEW + "=" + victim).then().statusCode(204);
  }

  @Test
  public void theOldNameIsNeverReadAndClearedOnSight() {
    String attacker = valueOf(deviceLine(rememberedLogin()));
    String victim = valueOf(deviceLine(rememberedLogin()));
    // The attacker's live secret under the old name, planted for the domain: not read.
    Response old = resume(OLD + "=" + attacker);
    old.then().statusCode(401);
    assertEquals(List.of(), lines(old, "qits-session="));
    assertTrue(lines(old, OLD + "=").contains(OLD_CLEAR), lines(old, OLD + "=").toString());
    // Beside the new one: the new one decides, the old one is cleared.
    Response both = resume(OLD + "=" + attacker + "; " + NEW + "=" + victim);
    both.then().statusCode(204);
    assertTrue(lines(both, OLD + "=").contains(OLD_CLEAR));
  }

  @Test
  public void aWriteWithEitherDeviceCookieNeedsAPlatformPage() {
    for (String cookie : List.of(NEW + "=x", OLD + "=x", "QITS-DEVICE=x")) {
      given()
          .header("Origin", "https://public.qits.wohlben.eu")
          .header("Cookie", cookie)
          .header("Authorization", basic(EDGE, EDGE_SECRET))
          .post("/idp/api/register-tokens")
          .then()
          .statusCode(403);
    }
  }

  @Test
  public void theBuiltInWebAuthnRoutesAreGone() {
    for (String path :
        List.of(
            "/idp/q/webauthn/login-options-challenge",
            "/idp/q/webauthn/register-options-challenge",
            "/idp/q/webauthn/logout",
            "/idp/q/webauthn/webauthn.js",
            "/idp/q/webauthn",
            "/.well-known/webauthn")) {
      for (String method : List.of("GET", "POST")) {
        Response r =
            given()
                .header("Origin", DOOR)
                .contentType(ContentType.JSON)
                .body("{\"name\":\"x\"}")
                .redirects()
                .follow(false)
                .request(method, path);
        assertEquals(404, r.statusCode(), method + " " + path);
        assertTrue(r.getHeaders().getValues("Set-Cookie").isEmpty(), method + " " + path);
      }
    }
  }

  // --- helpers ----------------------------------------------------------------------------------

  private static RequestSpecification https() {
    return given().header("X-Forwarded-Proto", "https").header("Origin", DOOR);
  }

  private static Response resume(String cookieHeader) {
    return https().header("Cookie", cookieHeader).post("/idp/api/auth/resume");
  }

  /** Registers an account and logs in with "remember this browser". */
  private static Response rememberedLogin() {
    String token =
        given()
            .header("Authorization", basic(EDGE, EDGE_SECRET))
            .post("/idp/api/register-tokens")
            .then()
            .statusCode(201)
            .extract()
            .path("token");
    String username = "user-" + UUID.randomUUID();
    Response registered =
        https()
            .contentType(ContentType.JSON)
            .body(new JsonObject().put("username", username).put("token", token).encode())
            .post("/idp/api/auth/register");
    registered.then().statusCode(200);
    String password = registered.jsonPath().getString("password");
    Response login =
        https()
            .contentType(ContentType.JSON)
            .body(
                new JsonObject()
                    .put("username", username)
                    .put("password", password)
                    .put("remember", true)
                    .encode())
            .post("/idp/api/auth/login");
    login.then().statusCode(200);
    return login;
  }

  private static List<String> lines(Response r, String prefix) {
    return r.getHeaders().getValues("Set-Cookie").stream().filter(l -> l.startsWith(prefix)).toList();
  }

  private static String deviceLine(Response r) {
    List<String> l = lines(r, NEW + "=");
    assertEquals(1, l.size(), r.getHeaders().getValues("Set-Cookie").toString());
    return l.get(0);
  }

  private static String valueOf(String line) {
    return line.substring(line.indexOf('=') + 1, line.indexOf(';'));
  }

  private static String basic(String clientId, String secret) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }
}
