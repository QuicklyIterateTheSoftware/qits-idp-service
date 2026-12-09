package eu.wohlben.qits.idp.api;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.vertx.core.json.JsonObject;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * The WebAuthn challenge cookie (qits-3523, twelfth review). The extension reads it with Vert.x
 * {@code getCookie}, first value wins; a planted second one would decide the ceremony. Every
 * ceremony therefore answers 400 when the name arrives more than once, in any spelling. Password
 * login does not read it and is not affected.
 */
@QuarkusTest
public class ChallengeCookieTest {

  private static final String EDGE = "test-broad";
  private static final String EDGE_SECRET = "test-broad-secret";
  private static final List<String> TWO =
      List.of(
          "_quarkus_webauthn_challenge=PLANTED; _quarkus_webauthn_challenge=REAL",
          "_quarkus_webauthn_challenge=REAL; x=1,_quarkus_webauthn_challenge=PLANTED",
          "_QUARKUS_WEBAUTHN_CHALLENGE=PLANTED; _quarkus_webauthn_challenge=REAL");

  @Test
  public void loginOptionsRefuseTwoChallengeCookies() {
    for (String cookie : TWO) {
      given()
          .header("Cookie", cookie)
          .contentType(ContentType.JSON)
          .body(new JsonObject().put("username", "someone").encode())
          .post("/idp/api/auth/login-options")
          .then()
          .statusCode(400)
          .body("error", equalTo("invalid_request"));
    }
  }

  @Test
  public void aPasskeyLoginRefusesTwoChallengeCookies() {
    for (String cookie : TWO) {
      given()
          .header("Cookie", cookie)
          .contentType(ContentType.JSON)
          .body(
              new JsonObject()
                  .put("username", "someone")
                  .put("assertion", new JsonObject().put("id", "x"))
                  .encode())
          .post("/idp/api/auth/login")
          .then()
          .statusCode(400)
          .body("error", equalTo("invalid_request"));
    }
  }

  @Test
  public void registerOptionsRefuseTwoChallengeCookies() {
    for (String cookie : TWO) {
      given()
          .header("Cookie", cookie)
          .contentType(ContentType.JSON)
          .body(new JsonObject().put("username", "someone").put("token", token()).encode())
          .post("/idp/api/auth/register-options")
          .then()
          .statusCode(400)
          .body("error", equalTo("invalid_request"));
    }
  }

  @Test
  public void aPasswordLoginDoesNotReadTheChallenge() {
    String username = "user-" + UUID.randomUUID();
    String password =
        given()
            .contentType(ContentType.JSON)
            .body(new JsonObject().put("username", username).put("token", token()).encode())
            .post("/idp/api/auth/register")
            .then()
            .statusCode(200)
            .extract()
            .path("password");
    given()
        .header("Cookie", TWO.get(0))
        .contentType(ContentType.JSON)
        .body(new JsonObject().put("username", username).put("password", password).encode())
        .post("/idp/api/auth/login")
        .then()
        .statusCode(200);
  }

  private static String token() {
    return given()
        .header("Authorization", basic(EDGE, EDGE_SECRET))
        .post("/idp/api/register-tokens")
        .then()
        .statusCode(201)
        .extract()
        .path("token");
  }

  private static String basic(String clientId, String secret) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }
}
