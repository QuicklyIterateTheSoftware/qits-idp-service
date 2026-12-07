package eu.wohlben.qits.idp.ingress;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.restassured.http.ContentType;
import io.restassured.specification.RequestSpecification;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * What every caller of idp depends on, asserted the same way behind the edge and with direct
 * ingress on (qits-3260). Each call takes a fresh request from {@code on}, which names the port:
 * the plain port as the edge and the services dial it, or the TLS port.
 *
 * <p>idp's anonymous paths stay anonymous and its own refusals stay its own: qits-ingress-core's
 * gate is off here, so no answer may change when the certificate is handed over.
 */
final class IdpSurface {

  static final String OWNER = "test-broad";

  static final String OWNER_SECRET = "test-broad-secret";

  /** The landing app's local development client and its loopback callback (DevSpaOAuthTest). */
  static final String LOOPBACK_CLIENT = "qits-landing-dev";

  static final String LOOPBACK_CALLBACK = "http://localhost:4200/auth/callback";

  private IdpSurface() {}

  /** Every answer below is the one idp gave behind the edge before qits-ingress-core. */
  static void answersAsBehindTheEdge(Supplier<RequestSpecification> on) {
    // The deployer's probe.
    on.get().get("/idp/q/health/ready").then().statusCode(200).body("status", equalTo("UP"));

    // Discovery and the key set: every service reads both at boot, with no credential.
    on.get()
        .get("/idp/.well-known/openid-configuration")
        .then()
        .statusCode(200)
        .body("issuer", notNullValue())
        .body("token_endpoint", endsWith("/idp/token"))
        .body("jwks_uri", endsWith("/idp/jwks"));
    on.get().get("/idp/jwks").then().statusCode(200).body("keys.size()", greaterThan(0));

    // The token API with client credentials, in the body and as Basic.
    on.get()
        .contentType(ContentType.URLENC)
        .body("grant_type=client_credentials&client_id=" + OWNER + "&client_secret=" + OWNER_SECRET)
        .post("/idp/token")
        .then()
        .statusCode(200)
        .body("token_type", equalTo("Bearer"))
        .body("access_token", notNullValue());
    on.get()
        .contentType(ContentType.URLENC)
        .header("Authorization", basic(OWNER, OWNER_SECRET))
        .body("grant_type=client_credentials")
        .post("/idp/token")
        .then()
        .statusCode(200)
        .body("access_token", notNullValue());
    // A wrong secret is idp's own refusal, with idp's own challenge.
    on.get()
        .contentType(ContentType.URLENC)
        .body("grant_type=client_credentials&client_id=" + OWNER + "&client_secret=wrong")
        .post("/idp/token")
        .then()
        .statusCode(401)
        .body("error", equalTo("invalid_client"))
        .header("WWW-Authenticate", "Basic realm=\"qits-platform-idp\"");

    // Token introspection: a commissioned qits_tok_ value, introspected by a service client.
    String token =
        on.get()
            .contentType(ContentType.JSON)
            .header("Authorization", basic(OWNER, OWNER_SECRET))
            .body(
                "{\"contextKind\":\"ingress-surface\",\"contextId\":\""
                    + UUID.randomUUID()
                    + "\"}")
            .post("/idp/api/tokens")
            .then()
            .statusCode(201)
            .extract()
            .path("token");
    on.get()
        .contentType(ContentType.JSON)
        .header("Authorization", basic(OWNER, OWNER_SECRET))
        .body("{\"token\":\"" + token + "\"}")
        .post("/idp/api/tokens/introspect")
        .then()
        .statusCode(200)
        .body("accessToken", notNullValue());
    // Without a credential it is idp that refuses, as before.
    on.get()
        .contentType(ContentType.JSON)
        .body("{\"token\":\"" + token + "\"}")
        .post("/idp/api/tokens/introspect")
        .then()
        .statusCode(401);
    on.get().get("/idp/api/tokens").then().statusCode(401);

    // The login page's own API is anonymous.
    on.get()
        .contentType(ContentType.JSON)
        .body("{}")
        .post("/idp/api/auth/login-options")
        .then()
        .statusCode(200)
        .body("challenge", notNullValue());

    // PKCE from a page with no session: bounced to the login page.
    String bounce =
        on.get()
            .redirects()
            .follow(false)
            .queryParam("response_type", "code")
            .queryParam("client_id", LOOPBACK_CLIENT)
            .queryParam("redirect_uri", LOOPBACK_CALLBACK)
            .queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
            .queryParam("code_challenge_method", "S256")
            .queryParam("state", "s")
            .get("/idp/authorize")
            .then()
            .statusCode(303)
            .header("Location", containsString("/idp/login?"))
            .extract()
            .header("Location");
    assertTrue(bounce.contains("return_path="), bounce);
  }

  static String basic(String id, String secret) {
    return "Basic "
        + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }
}
