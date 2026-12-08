package eu.wohlben.qits.idp.api;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

/**
 * qits-3498: on idp's own port, the page and every file without a content hash in its name answer
 * {@code no-cache}; only a content-hashed file keeps Quarkus' {@code immutable} default. Quinoa is
 * off in test mode, so the files under {@code src/test/resources/META-INF/resources/cache-probe/}
 * stand in for the client: Quarkus serves them through the same static-resource handler.
 * {@link IdpPackagedSurfaceIT} asserts the same on the real client in the packaged jar.
 */
@QuarkusTest
public class StaticCacheControlTest {

  @Test
  public void thePageRevalidates() {
    given()
        .when()
        .get("/cache-probe/index.html")
        .then()
        .statusCode(200)
        .header("Cache-Control", equalTo("no-cache"));
    given()
        .when()
        .get("/cache-probe/")
        .then()
        .statusCode(200)
        .header("Cache-Control", equalTo("no-cache"));
  }

  @Test
  public void aFileWithoutAHashRevalidates() {
    given()
        .when()
        .get("/cache-probe/logo.svg")
        .then()
        .statusCode(200)
        .header("Cache-Control", equalTo("no-cache"));
  }

  @Test
  public void aContentHashedFileStaysImmutable() {
    given()
        .when()
        .get("/cache-probe/main-4RS6EA47.js")
        .then()
        .statusCode(200)
        .header("Cache-Control", equalTo(StaticCacheControl.STATIC_DEFAULT));
  }

  /** The OIDC answers are not static resources; what they send is theirs and stays unchanged. */
  @Test
  public void theProtocolAnswersAreNotTouched() {
    given()
        .when()
        .get("/idp/.well-known/openid-configuration")
        .then()
        .statusCode(200)
        .header("Cache-Control", not(equalTo("no-cache")));
    given()
        .when()
        .get("/idp/jwks")
        .then()
        .statusCode(200)
        .header("Cache-Control", not(equalTo("no-cache")));
  }

  @Test
  public void theHashPatternIsTheEdges() {
    assertTrue(StaticCacheControl.isContentHashed("/idp/main-4RS6EA47.js"));
    assertTrue(StaticCacheControl.isContentHashed("/idp/styles-ABCD1234.css"));
    assertFalse(StaticCacheControl.isContentHashed("/idp/"));
    assertFalse(StaticCacheControl.isContentHashed("/idp/index.html"));
    assertFalse(StaticCacheControl.isContentHashed("/idp/favicon.ico"));
    assertFalse(StaticCacheControl.isContentHashed("/idp/logo-ABCDEFGH.svg"));
    assertTrue(StaticCacheControl.isStaticDefault("Public, Immutable, max-age=86400"));
    assertFalse(StaticCacheControl.isStaticDefault("no-store"));
  }
}
