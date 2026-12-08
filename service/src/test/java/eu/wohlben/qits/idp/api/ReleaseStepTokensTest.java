package eu.wohlben.qits.idp.api;

import static eu.wohlben.qits.idp.api.CommissionedTokensApiTest.basic;
import static eu.wohlben.qits.idp.api.CommissionedTokensApiTest.commissionClient;
import static eu.wohlben.qits.idp.api.CommissionedTokensApiTest.commissionRaw;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.idp.control.CommissionedTokens;
import eu.wohlben.qits.idp.control.CommissionedTokens.StoredToken;
import eu.wohlben.qits.idp.control.TokenService;
import eu.wohlben.qits.idp.persistence.IdpTokenRepository;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.ExtractableResponse;
import jakarta.inject.Inject;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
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

  /** {@code qits.idp.token-max-expires-in-seconds} as shipped. */
  private static final long MAX_EXPIRES_IN = 86400;

  @Inject CommissionedTokens tokens;

  @Inject IdpTokenRepository repository;

  @Inject TokenService tokenService;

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

  // --- item 2: an expiry -------------------------------------------------------------------

  @Test
  public void aCommissionWithoutExpiresInHasNoExpiry() {
    ExtractableResponse<?> issued =
        commissionRaw(OWNER, OWNER_SECRET, publishBody("rel-no-expiry", "[]"))
            .statusCode(201)
            .body("expiresAt", nullValue())
            .extract();
    listed(issued.path("tokenId")).body("expiresAt", nullValue());
    introspect(issued.path("token")).statusCode(200).body("expiresAt", nullValue());
    delete(issued.path("tokenId"));
  }

  @Test
  public void anExpiryIsAnsweredListedAndIntrospected() throws Exception {
    ExtractableResponse<?> issued =
        commissionRaw(OWNER, OWNER_SECRET, expiringBody("rel-expiry", 600)).statusCode(201).extract();
    Instant createdAt = Instant.parse(issued.path("createdAt"));
    Instant expiresAt = Instant.parse(issued.path("expiresAt"));
    assertEquals(createdAt.plusSeconds(600), expiresAt, "now plus expiresIn");

    listed(issued.path("tokenId")).body("expiresAt", equalTo(expiresAt.toString()));
    ExtractableResponse<?> answer =
        introspect(issued.path("token"))
            .statusCode(200)
            .body("expiresAt", equalTo(expiresAt.toString()))
            .body("expiresIn", equalTo(300))
            .extract();
    JwtClaims claims = PublishedJwks.verify(answer.path("accessToken"), "qits-platform");
    assertTrue(
        claims.getExpirationTime().getValue() <= expiresAt.getEpochSecond(),
        "the JWT never outlives the token");
    delete(issued.path("tokenId"));
  }

  @Test
  public void theIntrospectionJwtIsCutToWhatTheTokenHasLeft() throws Exception {
    ExtractableResponse<?> issued =
        commissionRaw(OWNER, OWNER_SECRET, expiringBody("rel-short", 30)).statusCode(201).extract();
    Instant expiresAt = Instant.parse(issued.path("expiresAt"));

    ExtractableResponse<?> answer = introspect(issued.path("token")).statusCode(200).extract();
    int expiresIn = answer.path("expiresIn");
    assertTrue(expiresIn > 0 && expiresIn <= 30, "at most what is left: " + expiresIn);
    JwtClaims claims = PublishedJwks.verify(answer.path("accessToken"), "qits-platform");
    assertTrue(claims.getExpirationTime().getValue() <= expiresAt.getEpochSecond());
    delete(issued.path("tokenId"));
  }

  @Test
  public void anExpiredTokenIsRefusedEverywhereButStillListedForItsOwner() {
    ExtractableResponse<?> issued =
        commissionRaw(OWNER, OWNER_SECRET, expiringBody("rel-expired", 600)).statusCode(201).extract();
    String token = issued.path("token");
    String tokenId = issued.path("tokenId");
    Instant past = Instant.now().minusSeconds(1).truncatedTo(ChronoUnit.SECONDS);
    backdate(tokenId, past);

    introspect(token).statusCode(404).body("error_description", equalTo("no live token for that value"));
    assertTrue(tokens.introspect(token).isEmpty(), "the control refuses it too");
    // A token that is no longer live cannot hand itself back: it does not authenticate.
    given()
        .header("Authorization", "Bearer " + token)
        .when()
        .delete("/idp/api/tokens/" + tokenId)
        .then()
        .statusCode(401);
    // The owner still sees it, with its expiry, and deletes it.
    listed(tokenId).body("expiresAt", equalTo(past.toString()));
    delete(tokenId);
  }

  @Test
  public void anExpiresInOutsideOneToTheMaximumIsA400WithNothingWritten() {
    for (long refused : List.of(0L, -1L, MAX_EXPIRES_IN + 1)) {
      commissionRaw(OWNER, OWNER_SECRET, expiringBody("rel-bad-expiry", refused))
          .statusCode(400)
          .body("error", equalTo("invalid_request"))
          .body("error_description", equalTo("expiresIn must be between 1 and 86400 seconds"));
    }
    assertTrue(
        tokens.listOwned(OWNER).stream().noneMatch(t -> t.contextId().equals("rel-bad-expiry")),
        "a refusal writes no row");
    ExtractableResponse<?> longest =
        commissionRaw(OWNER, OWNER_SECRET, expiringBody("rel-longest", MAX_EXPIRES_IN))
            .statusCode(201)
            .extract();
    delete(longest.path("tokenId"));
  }

  @Test
  public void anExchangeOrABearerReadOfAnExpiringTokenCarriesItsExpiry() {
    CommissionedTokens.Commissioned issued =
        tokens.commission(OWNER, "ci-run", "rel-exchange", Map.of("project", "p-1"), List.of(), 600L);
    StoredToken stored = issued.token();
    Map<String, Object> subject = tokenService.commissionedSubject(stored).orElseThrow();
    assertEquals(stored.expiresAt().getEpochSecond(), subject.get("exp"));

    TokenService.IssuedToken exchanged = tokenService.exchanged(subject, "dev-qits-egress");
    assertTrue(
        exchanged.expiresInSeconds() <= 600,
        "an exchange never outlives the token: " + exchanged.expiresInSeconds());

    StoredToken unlimited =
        tokens.commission(OWNER, "ci-run", "rel-exchange-unlimited", null, null).token();
    assertFalse(
        tokenService.commissionedSubject(unlimited).orElseThrow().containsKey("exp"),
        "no expiry, no exp");
    assertTrue(tokens.delete(stored.id(), OWNER));
    assertTrue(tokens.delete(unlimited.id(), OWNER));
  }

  @Test
  public void rotatingAFixedSubjectTokenTakesTheNewCommissionsExpiry() {
    CommissionedTokens.Commissioned first =
        tokens.commission(OWNER, "project-agent", "relexp-agent", null, null, 600L);
    assertTrue(first.token().expiresAt() != null);
    CommissionedTokens.Commissioned second =
        tokens.commission(OWNER, "project-agent", "relexp-agent", null, null, null);
    assertEquals(first.token().id(), second.token().id(), "the same row");
    assertNull(second.token().expiresAt(), "the rotation states no expiry, so it has none");
    assertTrue(tokens.delete(second.token().id(), OWNER));
  }

  // --- item 3: one repository -------------------------------------------------------------

  private static final String REPOSITORY_ID = "0193a1c2-7b4e-7f00-8a1b-2c3d4e5f6a7b";

  @Test
  public void aRepositoryClaimReachesTheRowTheListingAndTheJwt() throws Exception {
    ExtractableResponse<?> issued =
        commissionRaw(OWNER, OWNER_SECRET, repositoryBody("rel-repo", "\"" + REPOSITORY_ID + "\""))
            .statusCode(201)
            .body("claims.project", equalTo("p-1"))
            .body("claims.repository", equalTo(REPOSITORY_ID))
            .extract();
    listed(issued.path("tokenId")).body("claims.repository", equalTo(REPOSITORY_ID));

    JwtClaims claims = introspectedJwt(issued.path("token"));
    assertEquals(REPOSITORY_ID, claims.getClaimValueAsString("repository"));
    assertEquals("p-1", claims.getClaimValueAsString("project"));
    assertEquals(List.of(), claims.getStringListClaimValue("git_refs"), "and it pushes nothing");
    delete(issued.path("tokenId"));
  }

  @Test
  public void aRepositoryOfStarOrBlankOrOutsideTheCharsetIsA400WithNothingWritten() {
    for (String refused : List.of("\"*\"", "\" \"", "\"a b\"", "\"a=b\"")) {
      commissionRaw(OWNER, OWNER_SECRET, repositoryBody("rel-repo-refused", refused))
          .statusCode(400)
          .body("error", equalTo("invalid_request"));
    }
    assertTrue(
        tokens.listOwned(OWNER).stream().noneMatch(t -> t.contextId().equals("rel-repo-refused")),
        "a refusal writes no row");
  }

  @Test
  public void anExchangeCopiesTheRepositoryClaim() throws Exception {
    StoredToken stored =
        tokens
            .commission(
                OWNER,
                "ci-run",
                "rel-repo-exchange",
                Map.of("project", "p-1", "repository", REPOSITORY_ID),
                List.of())
            .token();
    Map<String, Object> subject = tokenService.commissionedSubject(stored).orElseThrow();
    String jwt = tokenService.exchanged(subject, "dev-qits-egress").accessToken();
    assertEquals(
        REPOSITORY_ID,
        PublishedJwks.verify(jwt, "qits-platform").getClaimValueAsString("repository"));
    assertTrue(tokens.delete(stored.id(), OWNER));
  }

  @Test
  public void aTokenThatStatesNoRepositoryCarriesNoRepositoryClaim() throws Exception {
    ExtractableResponse<?> issued =
        commissionRaw(OWNER, OWNER_SECRET, publishBody("rel-no-repo", "[]")).statusCode(201).extract();
    assertFalse(introspectedJwt(issued.path("token")).hasClaim("repository"));
    delete(issued.path("tokenId"));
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

  /** A step's token with {@code expiresIn}, pushing nothing. */
  static String expiringBody(String contextId, long expiresIn) {
    return "{\"contextKind\":\"ci-run\",\"contextId\":\""
        + contextId
        + "\",\"claims\":{\"project\":\"p-1\"},\"gitRefs\":[],\"expiresIn\":"
        + expiresIn
        + "}";
  }

  /** A step's token bound to one repository; {@code repository} is a JSON value. */
  static String repositoryBody(String contextId, String repository) {
    return "{\"contextKind\":\"ci-run\",\"contextId\":\""
        + contextId
        + "\",\"claims\":{\"project\":\"p-1\",\"repository\":"
        + repository
        + "},\"gitRefs\":[],\"expiresIn\":600}";
  }

  private void backdate(String tokenId, Instant expiresAt) {
    QuarkusTransaction.requiringNew()
        .run(() -> repository.findById(UUID.fromString(tokenId)).expiresAt = expiresAt);
  }

  static io.restassured.response.ValidatableResponse introspect(String token) {
    return given()
        .contentType(ContentType.JSON)
        .header("Authorization", basic(OWNER, OWNER_SECRET))
        .body("{\"token\":\"" + token + "\"}")
        .when()
        .post("/idp/api/tokens/introspect")
        .then();
  }

  /** The owner's listing, reduced to the one entry with this id. */
  static io.restassured.response.ValidatableResponse listed(String tokenId) {
    return given()
        .header("Authorization", basic(OWNER, OWNER_SECRET))
        .when()
        .get("/idp/api/tokens")
        .then()
        .statusCode(200)
        .rootPath("find { it.tokenId == '" + tokenId + "' }");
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
