package eu.wohlben.qits.idp.api;

import static eu.wohlben.qits.idp.api.CommissionedTokensApiTest.basic;
import static eu.wohlben.qits.idp.api.CommissionedTokensApiTest.commissionClient;
import static eu.wohlben.qits.idp.api.CommissionedTokensApiTest.commissionRaw;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.idp.control.CommissionedTokens;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.ExtractableResponse;
import jakarta.inject.Inject;
import java.util.List;
import org.jose4j.jwt.JwtClaims;
import org.junit.jupiter.api.Test;

/**
 * The tokens qits-release gives its steps (qits-3509): a {@code ci-run} token bound to one project,
 * which the automation publish step may use to push its own {@code rel/<request>/auto/<kind>}
 * branch and nothing else.
 *
 * <p>The owner is the suite's service client {@code test-broad}, as in {@link
 * CommissionedTokensApiTest}. Every test names its own context id, because the suite shares one
 * store.
 */
@QuarkusTest
public class ReleaseStepTokensTest {

  private static final String OWNER = "test-broad";
  private static final String OWNER_SECRET = "test-broad-secret";

  private static final String AUTOMATION_REF = "refs/heads/rel/qits-idp-service-rr-268/auto/openapi";

  @Inject CommissionedTokens tokens;

  // --- item 1: the publish step's branch ------------------------------------------------------

  @Test
  public void aServiceClientCommissionsACiRunTokenThatPushesOnlyItsAutomationBranch()
      throws Exception {
    ExtractableResponse<?> issued =
        commissionRaw(OWNER, OWNER_SECRET, publishBody("rel-publish", "[\"" + AUTOMATION_REF + "\"]"))
            .statusCode(201)
            .body("contextKind", equalTo("ci-run"))
            .body("claims.project", equalTo("p-1"))
            .body("gitRefs", equalTo(List.of(AUTOMATION_REF)))
            .extract();

    String subject = issued.path("subject");
    JwtClaims claims = introspectedJwt(issued.path("token"));
    assertEquals(List.of(AUTOMATION_REF), claims.getStringListClaimValue("git_refs"));
    assertEquals("ci-run", claims.getClaimValueAsString("context_kind"));
    assertEquals("p-1", claims.getClaimValueAsString("project"));
    assertEquals(
        List.of("qits:ci-run", "clients/" + subject),
        claims.getStringListClaimValue("groups"),
        "the kind's role, never the owner's qits:system");
    delete(issued.path("tokenId"));
  }

  @Test
  public void aRefOutsideABranchOrWithAStarInsideIsA400WithNothingWritten() {
    for (String refused :
        List.of(
            "refs/tags/rel/qits-idp-service-rr-268/auto/openapi",
            "rel/qits-idp-service-rr-268/auto/openapi",
            "refs/heads/rel/*/auto/openapi",
            "refs/heads/rel/qits-idp-service-rr-268/auto/open\\u0001api")) {
      commissionRaw(OWNER, OWNER_SECRET, publishBody("rel-refused", "[\"" + refused + "\"]"))
          .statusCode(400)
          .body("error", equalTo("invalid_request"));
    }
    assertTrue(
        tokens.listOwned(OWNER).stream().noneMatch(t -> t.contextId().equals("rel-refused")),
        "a refusal writes no row");
  }

  @Test
  public void aCommissionedClientMayNotCommissionTheStepsToken() {
    ExtractableResponse<?> client = commissionClient("workspace", "rel-not-a-service");
    commissionRaw(
            client.path("clientId"),
            client.path("secret"),
            publishBody("rel-by-a-client", "[\"" + AUTOMATION_REF + "\"]"))
        .statusCode(403)
        .body("error", equalTo("access_denied"));
  }

  // --- helpers ------------------------------------------------------------------------------

  /** What qits-release sends for a step's token: kind ci-run, one project, the given refs. */
  static String publishBody(String contextId, String gitRefs) {
    return "{\"contextKind\":\"ci-run\",\"contextId\":\""
        + contextId
        + "\",\"claims\":{\"project\":\"p-1\"},\"gitRefs\":"
        + gitRefs
        + "}";
  }

  static JwtClaims introspectedJwt(String token) throws Exception {
    String jwt =
        given()
            .contentType(ContentType.JSON)
            .header("Authorization", basic(OWNER, OWNER_SECRET))
            .body("{\"token\":\"" + token + "\"}")
            .when()
            .post("/idp/api/tokens/introspect")
            .then()
            .statusCode(200)
            .extract()
            .path("accessToken");
    return PublishedJwks.verify(jwt, "qits-platform");
  }

  static void delete(String tokenId) {
    given()
        .header("Authorization", basic(OWNER, OWNER_SECRET))
        .when()
        .delete("/idp/api/tokens/" + tokenId)
        .then()
        .statusCode(204);
  }
}
