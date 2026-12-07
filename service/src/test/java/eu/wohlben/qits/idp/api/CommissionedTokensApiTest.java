package eu.wohlben.qits.idp.api;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.idp.control.CommissionedTokens;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.ExtractableResponse;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.jose4j.jwt.JwtClaims;
import org.junit.jupiter.api.Test;

/**
 * The commissioned-token API end to end (qits-449): a service client commissions an opaque token
 * for a context, lists its own, and deletes one — or the token deletes itself — after which the
 * very next introspection refuses it. And introspection itself (qits-450): a service client turns a
 * value into the identity behind it and a short JWT minted as for a commissioned client of that
 * kind, verified here against the published JWKS like any other token.
 *
 * <p>The owners are the suite's adopted service clients, {@code test-broad} and {@code test-narrow}, as in
 * {@link CommissionedClientsTest}. Every test names its own {@code contextKind}, because the suite
 * shares one store and a listing check filters on it.
 */
@QuarkusTest
public class CommissionedTokensApiTest {

  private static final String OWNER = "test-broad";
  private static final String OWNER_SECRET = "test-broad-secret";
  private static final String OTHER_OWNER = "test-narrow";
  private static final String OTHER_OWNER_SECRET = "test-narrow-secret";

  @Inject CommissionedTokens tokens;

  @Test
  public void theValueIsAPrefixedOpaqueTokenAndTheSubjectReadsLikeAClientId() {
    ExtractableResponse<?> issued =
        commissionRaw(
                OWNER,
                OWNER_SECRET,
                "{\"contextKind\":\"tok-shape\",\"contextId\":\"Run/4711\","
                    + "\"claims\":{\"project\":\"qits\"},\"gitRefs\":[\"refs/heads/a\"]}")
            .statusCode(201)
            .header("Cache-Control", "no-store")
            .header("Pragma", "no-cache")
            .body("owner", equalTo(OWNER))
            .body("contextKind", equalTo("tok-shape"))
            .body("contextId", equalTo("Run/4711"))
            .body("claims.project", equalTo("qits"))
            .body("gitRefs", equalTo(List.of("refs/heads/a")))
            .extract();

    String token = issued.path("token");
    assertTrue(
        token.matches("qits_tok_[A-Za-z0-9_-]{43}"),
        "the prefix, then 32 random bytes base64url unpadded: " + token);
    String subject = issued.path("subject");
    assertTrue(
        subject.matches("tok-tok-shape-run-4711-[A-Za-z0-9_-]{22}"),
        "tok-<kind>-<context slug>-<random>: " + subject);
    UUID.fromString(issued.path("tokenId"));
  }

  @Test
  public void aCommissionedClientMayNotCommissionAToken() {
    ExtractableResponse<?> client =
        given()
            .contentType(ContentType.JSON)
            .header("Authorization", basic(OWNER, OWNER_SECRET))
            .body("{\"contextKind\":\"tok-spread\",\"contextId\":\"ctx\"}")
            .when()
            .post("/idp/api/clients")
            .then()
            .statusCode(201)
            .extract();

    commissionRaw(
            client.path("clientId"),
            client.path("secret"),
            "{\"contextKind\":\"tok-spread\",\"contextId\":\"ctx-child\"}")
        .statusCode(403)
        .body("error", equalTo("access_denied"));
    assertEquals(List.of(), listedIds(OWNER, OWNER_SECRET, "tok-spread"));
  }

  @Test
  public void aTokenCannotAuthenticateToCommission() {
    String token = commission(OWNER, OWNER_SECRET, "tok-bearer-post", "ctx").path("token");

    given()
        .contentType(ContentType.JSON)
        .header("Authorization", "Bearer " + token)
        .body("{\"contextKind\":\"tok-bearer-post\",\"contextId\":\"ctx-child\"}")
        .when()
        .post("/idp/api/tokens")
        .then()
        .statusCode(401)
        .body("error", equalTo("invalid_client"));
  }

  @Test
  public void theListingAcceptsTheAgentRoleAndRefusesACallerWithNeither() {
    // A commissioned client of an agent kind holds qits:agent: 200, and its own (empty) listing.
    ExtractableResponse<?> agent = commissionClient("workspace", "tok-list-agent");
    given()
        .header("Authorization", basic(agent.path("clientId"), agent.path("secret")))
        .when()
        .get("/idp/api/tokens")
        .then()
        .statusCode(200)
        .body("size()", equalTo(0));

    // A kind with no role at all: 403, as on the clients door.
    ExtractableResponse<?> none = commissionClient("tok-list-none", "tok-list-none");
    given()
        .header("Authorization", basic(none.path("clientId"), none.path("secret")))
        .when()
        .get("/idp/api/tokens")
        .then()
        .statusCode(403);

    given().when().get("/idp/api/tokens").then().statusCode(401);
  }

  @Test
  public void theListingIsTheOwnersOwnAndNeverCarriesAValue() {
    String kind = "tok-api-listing";
    ExtractableResponse<?> mine = commission(OWNER, OWNER_SECRET, kind, "ctx-mine");
    ExtractableResponse<?> theirs = commission(OTHER_OWNER, OTHER_OWNER_SECRET, kind, "ctx-theirs");

    List<String> ownersOwn = listedIds(OWNER, OWNER_SECRET, kind);
    assertEquals(List.of(mine.<String>path("tokenId")), ownersOwn);
    assertEquals(
        List.of(theirs.<String>path("tokenId")), listedIds(OTHER_OWNER, OTHER_OWNER_SECRET, kind));

    String row = "find { it.tokenId == '" + mine.path("tokenId") + "' }.";
    String document =
        given()
            .header("Authorization", basic(OWNER, OWNER_SECRET))
            .when()
            .get("/idp/api/tokens")
            .then()
            .statusCode(200)
            .body(row + "subject", equalTo(mine.path("subject")))
            .body(row + "owner", equalTo(OWNER))
            .body(row + "contextId", equalTo("ctx-mine"))
            .body(row + "createdAt", org.hamcrest.Matchers.notNullValue())
            .extract()
            .asString();
    assertFalse(document.contains(mine.<String>path("token")), "a listing must not carry a value");
    assertFalse(document.contains("qits_tok_"), "nor any value at all");
    assertFalse(document.contains("tokenHash"), "nor the hash of one");
  }

  @Test
  public void onlyTheOwnerDeletesAndTheNextIntrospectionRefusesIt() {
    ExtractableResponse<?> issued = commission(OWNER, OWNER_SECRET, "tok-api-delete", "ctx");
    String id = issued.path("tokenId");
    String value = issued.path("token");

    delete(basic(OTHER_OWNER, OTHER_OWNER_SECRET), id)
        .statusCode(404)
        .body("error", equalTo("not_found"));
    assertTrue(tokens.introspect(value).isPresent(), "another owner changed nothing");

    delete(basic(OWNER, OWNER_SECRET), id).statusCode(204);

    assertTrue(tokens.introspect(value).isEmpty(), "gone on the very next introspection");
    assertEquals(List.of(), listedIds(OWNER, OWNER_SECRET, "tok-api-delete"));
    delete(basic(OWNER, OWNER_SECRET), id).statusCode(404);
  }

  @Test
  public void anUnknownIdAndAMalformedIdAreTheSame404() {
    delete(basic(OWNER, OWNER_SECRET), UUID.randomUUID().toString())
        .statusCode(404)
        .body("error", equalTo("not_found"));
    delete(basic(OWNER, OWNER_SECRET), "not-a-uuid")
        .statusCode(404)
        .body("error", equalTo("not_found"));
  }

  @Test
  public void aTokenMayHandItselfBackAndNothingElse() {
    ExtractableResponse<?> own = commission(OWNER, OWNER_SECRET, "tok-self", "ctx-own");
    ExtractableResponse<?> sibling = commission(OWNER, OWNER_SECRET, "tok-self", "ctx-sibling");

    // A live token naming a different id is told what an unknown id is told.
    delete("Bearer " + own.path("token"), sibling.path("tokenId")).statusCode(404);
    assertTrue(tokens.introspect(sibling.<String>path("token")).isPresent());

    delete("Bearer " + own.path("token"), own.path("tokenId")).statusCode(204);
    assertTrue(tokens.introspect(own.<String>path("token")).isEmpty());

    // And once gone it authenticates nothing.
    delete("Bearer " + own.path("token"), own.path("tokenId"))
        .statusCode(401)
        .body("error", equalTo("invalid_client"));

    delete(basic(OWNER, OWNER_SECRET), sibling.path("tokenId")).statusCode(204);
  }

  @Test
  public void aRefusedClaimOrRefIsA400WithNothingWritten() {
    commissionRaw(
            OWNER,
            OWNER_SECRET,
            "{\"contextKind\":\"tok-bad-claim\",\"contextId\":\"ctx\","
                + "\"claims\":{\"project\":\"*\"}}")
        .statusCode(400)
        .body("error", equalTo("invalid_request"));
    commissionRaw(
            OWNER,
            OWNER_SECRET,
            "{\"contextKind\":\"tok-bad-claim\",\"contextId\":\"ctx\","
                + "\"gitRefs\":[\"refs/tags/v1\"]}")
        .statusCode(400)
        .body("error", equalTo("invalid_request"));
    commissionRaw(OWNER, OWNER_SECRET, "{\"contextKind\":\"CI Run\",\"contextId\":\"ctx\"}")
        .statusCode(400);

    assertEquals(List.of(), listedIds(OWNER, OWNER_SECRET, "tok-bad-claim"));
  }

  // --- git refs replace (qits-801) ---------------------------------------------------------------

  @Test
  public void theOwnerReplacesAndTheNextIntrospectionCarriesTheNewRefs() throws Exception {
    ExtractableResponse<?> issued =
        commissionRaw(
                OWNER,
                OWNER_SECRET,
                "{\"contextKind\":\"tok-api-replace\",\"contextId\":\"ctx\","
                    + "\"gitRefs\":[\"refs/heads/a\"]}")
            .statusCode(201)
            .extract();
    String id = issued.path("tokenId");

    replaceGitRefs(basic(OWNER, OWNER_SECRET), id, "[\"refs/heads/b\"]")
        .statusCode(200)
        .body("tokenId", equalTo(id))
        .body("gitRefs", equalTo(List.of("refs/heads/b")));

    JwtClaims claims =
        PublishedJwks.verify(
            introspect(basic(OWNER, OWNER_SECRET), issued.path("token"))
                .statusCode(200)
                .extract()
                .path("accessToken"),
            "qits-platform");
    assertEquals(List.of("refs/heads/b"), claims.getStringListClaimValue("git_refs"));
  }

  @Test
  public void anEmptyListMeansPushNothing() {
    ExtractableResponse<?> issued = commission(OWNER, OWNER_SECRET, "tok-api-replace-empty", "ctx");

    replaceGitRefs(basic(OWNER, OWNER_SECRET), issued.path("tokenId"), "[]")
        .statusCode(200)
        .body("gitRefs", equalTo(List.of()));
  }

  @Test
  public void anotherOwnerAndAnUnknownIdAreTheSame404() {
    ExtractableResponse<?> issued = commission(OWNER, OWNER_SECRET, "tok-api-replace-404", "ctx");

    replaceGitRefs(basic(OTHER_OWNER, OTHER_OWNER_SECRET), issued.path("tokenId"), "[]")
        .statusCode(404)
        .body("error", equalTo("not_found"));
    replaceGitRefs(basic(OWNER, OWNER_SECRET), UUID.randomUUID().toString(), "[]")
        .statusCode(404)
        .body("error", equalTo("not_found"));
    assertTrue(tokens.introspect(issued.<String>path("token")).isPresent(), "unchanged");
  }

  @Test
  public void aCommissionedClientMayNotReplaceGitRefs() {
    ExtractableResponse<?> issued = commission(OWNER, OWNER_SECRET, "tok-api-replace-403", "ctx");
    ExtractableResponse<?> client = commissionClient("tok-api-replace-403", "ctx-client");

    replaceGitRefs(
            basic(client.path("clientId"), client.path("secret")), issued.path("tokenId"), "[]")
        .statusCode(403)
        .body("error", equalTo("access_denied"));
    replaceGitRefs("Bearer " + issued.<String>path("token"), issued.path("tokenId"), "[]")
        .statusCode(401);
  }

  @Test
  public void aBodyWithNoListIsA400() {
    ExtractableResponse<?> issued = commission(OWNER, OWNER_SECRET, "tok-api-replace-400", "ctx");

    given()
        .contentType(ContentType.JSON)
        .header("Authorization", basic(OWNER, OWNER_SECRET))
        .body("{}")
        .when()
        .put("/idp/api/tokens/" + issued.<String>path("tokenId") + "/git-refs")
        .then()
        .statusCode(400)
        .body("error", equalTo("invalid_request"));

    replaceGitRefs(basic(OWNER, OWNER_SECRET), issued.path("tokenId"), "[\"refs/tags/v1\"]")
        .statusCode(400)
        .body("error", equalTo("invalid_request"));
  }

  private static ValidatableResponse replaceGitRefs(
      String authorization, String tokenId, String gitRefsJson) {
    return given()
        .contentType(ContentType.JSON)
        .header("Authorization", authorization)
        .body("{\"gitRefs\":" + gitRefsJson + "}")
        .when()
        .put("/idp/api/tokens/" + tokenId + "/git-refs")
        .then();
  }

  // --- introspection (qits-450) -----------------------------------------------------------------

  @Test
  public void introspectionAnswersTheTokenAndAJwtMintedAsForACommissionedClient() throws Exception {
    ExtractableResponse<?> issued =
        commissionRaw(
                OWNER,
                OWNER_SECRET,
                "{\"contextKind\":\"ci-run\",\"contextId\":\"tok-introspect\","
                    + "\"claims\":{\"project\":\"qits\"},\"gitRefs\":[\"refs/heads/a\"]}")
            .statusCode(201)
            .extract();
    String subject = issued.path("subject");

    ExtractableResponse<?> answer =
        introspect(basic(OWNER, OWNER_SECRET), issued.path("token"))
            .statusCode(200)
            .header("Cache-Control", "no-store")
            .body("tokenId", equalTo(issued.path("tokenId")))
            .body("subject", equalTo(subject))
            .body("roles", equalTo(List.of("qits:ci-run", "clients/" + subject)))
            .body("claims.project", equalTo("qits"))
            .body("gitRefs", equalTo(List.of("refs/heads/a")))
            .body("contextKind", equalTo("ci-run"))
            .body("contextId", equalTo("tok-introspect"))
            .body("expiresIn", equalTo(300))
            .extract();

    JwtClaims claims = PublishedJwks.verify(answer.path("accessToken"), "qits-platform");
    assertEquals(subject, claims.getSubject());
    assertEquals(
        List.of("qits:ci-run", "clients/" + subject),
        claims.getStringListClaimValue("groups"),
        "the kind's role and the token's own self-role; never the owner's");
    assertEquals(
        List.of("qits-platform"),
        PublishedJwks.audienceOf(claims),
        "the one audience, like every token's — nothing is read from the owner");
    assertEquals("ci-run", claims.getClaimValueAsString("context_kind"));
    assertEquals("tok-introspect", claims.getClaimValueAsString("context_id"));
    assertEquals(List.of("refs/heads/a"), claims.getStringListClaimValue("git_refs"));
    assertEquals("qits", claims.getClaimValueAsString("project"), "the stated claim, verbatim");
    assertEquals(
        300L,
        claims.getExpirationTime().getValue() - claims.getIssuedAt().getValue(),
        "qits.idp.token-introspection-jwt-ttl-seconds, not the client token's hour");
  }

  @Test
  public void anAgentClaimStatedOnTheTokenReachesTheIntrospectionJwt() throws Exception {
    // qits-1213: the JWT the edge gets for an agent's token says which agent is calling.
    String agentId = "07a79d74-b3ff-40a3-9b66-bceda7435a37";
    ExtractableResponse<?> issued =
        commissionRaw(
                OWNER,
                OWNER_SECRET,
                "{\"contextKind\":\"workspace\",\"contextId\":\"agent-" + agentId + "\","
                    + "\"claims\":{\"project\":\"qits\",\"agent\":\"" + agentId + "\"}}")
            .statusCode(201)
            .extract();

    ExtractableResponse<?> answer =
        introspect(basic(OWNER, OWNER_SECRET), issued.path("token"))
            .statusCode(200)
            .body("claims.agent", equalTo(agentId))
            .extract();
    JwtClaims claims = PublishedJwks.verify(answer.path("accessToken"), "qits-platform");
    assertEquals(agentId, claims.getClaimValueAsString("agent"), "the stated claim, verbatim");
    assertEquals("qits", claims.getClaimValueAsString("project"));
    delete(basic(OWNER, OWNER_SECRET), issued.path("tokenId")).statusCode(204);
  }

  @Test
  public void anAgentClaimOfStarIsRefused() {
    commissionRaw(
            OWNER,
            OWNER_SECRET,
            "{\"contextKind\":\"workspace\",\"contextId\":\"agent-wild\","
                + "\"claims\":{\"agent\":\"*\"}}")
        .statusCode(400);
  }

  @Test
  public void anAgentContainerTokenIntrospectsWithTheAgentRole() throws Exception {
    // agent-container gets qits:agent for a commissioned client (CommissionedGitRefsTest) and for
    // a commissioned token alike (CommissionRoles#forKind is the one map TokenService and
    // ClientRegistry both read) — the front desk's registration token relies on the same map
    // holding for its own kinds.
    ExtractableResponse<?> issued =
        commissionRaw(
                OWNER,
                OWNER_SECRET,
                "{\"contextKind\":\"agent-container\",\"contextId\":\"tok-agent-container\","
                    + "\"claims\":{\"project\":\"qits\"},\"gitRefs\":[\"refs/heads/a\"]}")
            .statusCode(201)
            .extract();
    String subject = issued.path("subject");
    String id = issued.path("tokenId");

    ExtractableResponse<?> answer =
        introspect(basic(OWNER, OWNER_SECRET), issued.path("token"))
            .statusCode(200)
            .body("roles", equalTo(List.of("qits:agent", "clients/" + subject)))
            .body("contextKind", equalTo("agent-container"))
            .extract();
    JwtClaims claims = PublishedJwks.verify(answer.path("accessToken"), "qits-platform");
    assertEquals(
        List.of("qits:agent", "clients/" + subject),
        claims.getStringListClaimValue("groups"),
        "the kind's role and the token's own self-role; never the owner's");
    assertEquals("agent-container", claims.getClaimValueAsString("context_kind"));
    delete(basic(OWNER, OWNER_SECRET), id).statusCode(204);
  }

  @Test
  public void anAdminWorkspaceTokenIntrospectsWithTheAdminAgentRole() throws Exception {
    // qits-628 follow-up: a workspace-admin token is minted like a workspace's, plus
    // qits:admin-agent — and its git refs are replaced by the owner exactly as for any token.
    ExtractableResponse<?> issued =
        commissionRaw(
                OWNER,
                OWNER_SECRET,
                "{\"contextKind\":\"workspace-admin\",\"contextId\":\"tok-admin-ws\","
                    + "\"claims\":{\"project\":\"qits\"},\"gitRefs\":[\"refs/heads/a\"]}")
            .statusCode(201)
            .extract();
    String subject = issued.path("subject");
    String id = issued.path("tokenId");

    replaceGitRefs(basic(OWNER, OWNER_SECRET), id, "[\"refs/heads/b\"]").statusCode(200);

    ExtractableResponse<?> answer =
        introspect(basic(OWNER, OWNER_SECRET), issued.path("token"))
            .statusCode(200)
            .body("roles", equalTo(List.of("qits:agent", "qits:admin-agent", "clients/" + subject)))
            .body("contextKind", equalTo("workspace-admin"))
            .extract();
    JwtClaims claims = PublishedJwks.verify(answer.path("accessToken"), "qits-platform");
    assertEquals(
        List.of("qits:agent", "qits:admin-agent", "clients/" + subject),
        claims.getStringListClaimValue("groups"));
    assertEquals("workspace-admin", claims.getClaimValueAsString("context_kind"));
    assertEquals(List.of("refs/heads/b"), claims.getStringListClaimValue("git_refs"));
    assertEquals("qits", claims.getClaimValueAsString("project"), "the stated claim, verbatim");
    delete(basic(OWNER, OWNER_SECRET), id).statusCode(204);
  }

  @Test
  public void aTokenThatStatedNoRefsCarriesNoGitRefsClaim() throws Exception {
    String token = commission(OWNER, OWNER_SECRET, "tok-introspect-bare", "ctx").path("token");

    JwtClaims claims =
        PublishedJwks.verify(
            introspect(basic(OWNER, OWNER_SECRET), token)
                .statusCode(200)
                .extract()
                .path("accessToken"),
            "qits-platform");
    assertFalse(claims.hasClaim("git_refs"), "no list stated, no claim — as for a client");
    assertFalse(claims.hasClaim("project"), "and no owner claim inherited");
  }

  @Test
  public void aDeletedTokenIsA404OnTheVeryNextIntrospection() {
    ExtractableResponse<?> issued = commission(OWNER, OWNER_SECRET, "tok-introspect-gone", "ctx");
    introspect(basic(OWNER, OWNER_SECRET), issued.path("token")).statusCode(200);

    delete(basic(OWNER, OWNER_SECRET), issued.path("tokenId")).statusCode(204);

    introspect(basic(OWNER, OWNER_SECRET), issued.path("token"))
        .statusCode(404)
        .body("error", equalTo("not_found"));
  }

  @Test
  public void onlyAServiceClientIntrospects() {
    String token = commission(OWNER, OWNER_SECRET, "tok-introspect-who", "ctx").path("token");
    ExtractableResponse<?> client = commissionClient("tok-introspect-who", "ctx-client");

    introspect(basic(client.path("clientId"), client.path("secret")), token)
        .statusCode(403)
        .body("error", equalTo("access_denied"));
    introspect("Bearer " + token, token).statusCode(401);
    given()
        .contentType(ContentType.JSON)
        .body("{\"token\":\"" + token + "\"}")
        .when()
        .post("/idp/api/tokens/introspect")
        .then()
        .statusCode(401);
  }

  @Test
  public void garbageAndJwtsAre404AndABlankValueIs400() {
    introspect(basic(OWNER, OWNER_SECRET), "qits_tok_" + "A".repeat(43))
        .statusCode(404)
        .body("error", equalTo("not_found"));
    introspect(basic(OWNER, OWNER_SECRET), "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln")
        .statusCode(404)
        .body("error", equalTo("not_found"));
    introspect(basic(OWNER, OWNER_SECRET), "   ")
        .statusCode(400)
        .body("error", equalTo("invalid_request"));
    given()
        .contentType(ContentType.JSON)
        .header("Authorization", basic(OWNER, OWNER_SECRET))
        .body("{}")
        .when()
        .post("/idp/api/tokens/introspect")
        .then()
        .statusCode(400);
  }

  // --- project-agent: one fixed subject, rotated in place (qits-2518) ---------------------------

  @Test
  public void aProjectAgentTokenHasItsContextAsItsSubjectAndTheAgentRole() throws Exception {
    ExtractableResponse<?> issued =
        commissionRaw(
                OWNER,
                OWNER_SECRET,
                "{\"contextKind\":\"project-agent\",\"contextId\":\"qits-developer\","
                    + "\"claims\":{\"project\":\"qits\"}}")
            .statusCode(201)
            .body("contextKind", equalTo("project-agent"))
            .body("contextId", equalTo("qits-developer"))
            .extract();
    String subject = issued.path("subject");
    assertEquals("tok-project-agent-qits-developer", subject, "verbatim: no slug, no random tail");

    ExtractableResponse<?> answer =
        introspect(basic(OWNER, OWNER_SECRET), issued.path("token"))
            .statusCode(200)
            .body("subject", equalTo(subject))
            .body("roles", equalTo(List.of("qits:agent", "clients/" + subject)))
            .extract();
    JwtClaims claims = PublishedJwks.verify(answer.path("accessToken"), "qits-platform");
    assertEquals(subject, claims.getSubject());
    assertEquals(
        List.of("qits:agent", "clients/" + subject), claims.getStringListClaimValue("groups"));
    assertEquals("project-agent", claims.getClaimValueAsString("context_kind"));
    delete(basic(OWNER, OWNER_SECRET), issued.path("tokenId")).statusCode(204);
  }

  @Test
  public void theSameOwnerCommissioningAgainRotatesTheOneRowInPlace() throws Exception {
    String body =
        "{\"contextKind\":\"project-agent\",\"contextId\":\"tok-rotate-agent\","
            + "\"gitRefs\":[\"refs/heads/a\"]}";
    ExtractableResponse<?> first =
        commissionRaw(OWNER, OWNER_SECRET, body).statusCode(201).extract();
    ExtractableResponse<?> second =
        commissionRaw(
                OWNER,
                OWNER_SECRET,
                "{\"contextKind\":\"project-agent\",\"contextId\":\"tok-rotate-agent\","
                    + "\"claims\":{\"project\":\"tok-rotate\"},\"gitRefs\":[\"refs/heads/b\"]}")
            .statusCode(201)
            .body("subject", equalTo("tok-project-agent-tok-rotate-agent"))
            .body("tokenId", equalTo(first.<String>path("tokenId")))
            .body("claims.project", equalTo("tok-rotate"))
            .body("gitRefs", equalTo(List.of("refs/heads/b")))
            .extract();

    String oldValue = first.path("token");
    String newValue = second.path("token");
    assertFalse(oldValue.equals(newValue), "a rotation answers a new value");
    assertTrue(tokens.introspect(oldValue).isEmpty(), "the old value stops at once");
    introspect(basic(OWNER, OWNER_SECRET), oldValue).statusCode(404);
    JwtClaims claims =
        PublishedJwks.verify(
            introspect(basic(OWNER, OWNER_SECRET), newValue)
                .statusCode(200)
                .extract()
                .path("accessToken"),
            "qits-platform");
    assertEquals(List.of("refs/heads/b"), claims.getStringListClaimValue("git_refs"));
    assertEquals("tok-rotate", claims.getClaimValueAsString("project"));
    assertTrue(
        Instant.parse(second.path("createdAt")).compareTo(Instant.parse(first.path("createdAt")))
            >= 0,
        "createdAt is the rotation time");
    assertEquals(
        1,
        tokens.listOwned(OWNER).stream()
            .filter(t -> t.subject().equals("tok-project-agent-tok-rotate-agent"))
            .count(),
        "never a second row");
    delete(basic(OWNER, OWNER_SECRET), first.path("tokenId")).statusCode(204);
  }

  @Test
  public void anotherOwnerCommissioningTheSameSubjectIsA409() {
    ExtractableResponse<?> mine =
        commission(OWNER, OWNER_SECRET, "project-agent", "tok-held-agent");

    commissionRaw(
            OTHER_OWNER,
            OTHER_OWNER_SECRET,
            "{\"contextKind\":\"project-agent\",\"contextId\":\"tok-held-agent\"}")
        .statusCode(409)
        .body("error", equalTo("conflict"))
        .body(
            "error_description",
            equalTo("subject tok-project-agent-tok-held-agent is held by another commissioner"));

    assertTrue(tokens.introspect(mine.<String>path("token")).isPresent(), "the holder's is intact");
    assertEquals(List.of(), listedIds(OTHER_OWNER, OTHER_OWNER_SECRET, "project-agent"));
    delete(basic(OWNER, OWNER_SECRET), mine.path("tokenId")).statusCode(204);
  }

  @Test
  public void aProjectAgentContextIdThatIsNotProjectDashAgentIsA400() {
    for (String contextId : List.of("Qits-Developer", "qits-Developer", "qitsdeveloper", "-x-y")) {
      commissionRaw(
              OWNER,
              OWNER_SECRET,
              "{\"contextKind\":\"project-agent\",\"contextId\":\"" + contextId + "\"}")
          .statusCode(400)
          .body("error", equalTo("invalid_request"));
    }
  }

  @Test
  public void aLongProjectAgentContextIdKeepsItsWholeSubject() {
    String contextId = "tok-long-project-agent-context-id-abcdef";
    assertEquals(40, contextId.length());
    ExtractableResponse<?> issued = commission(OWNER, OWNER_SECRET, "project-agent", contextId);
    assertEquals("tok-project-agent-" + contextId, issued.<String>path("subject"));
    delete(basic(OWNER, OWNER_SECRET), issued.path("tokenId")).statusCode(204);
  }

  // --- helpers ------------------------------------------------------------------------------

  private static ValidatableResponse introspect(String authorization, String token) {
    return given()
        .contentType(ContentType.JSON)
        .header("Authorization", authorization)
        .body("{\"token\":\"" + token + "\"}")
        .when()
        .post("/idp/api/tokens/introspect")
        .then();
  }

  static ExtractableResponse<?> commission(
      String owner, String secret, String contextKind, String contextId) {
    return commissionRaw(
            owner,
            secret,
            "{\"contextKind\":\"" + contextKind + "\",\"contextId\":\"" + contextId + "\"}")
        .statusCode(201)
        .extract();
  }

  static ValidatableResponse commissionRaw(String owner, String secret, String body) {
    return given()
        .contentType(ContentType.JSON)
        .header("Authorization", basic(owner, secret))
        .body(body)
        .when()
        .post("/idp/api/tokens")
        .then();
  }

  /** A commissioned CLIENT of this kind, owned by {@link #OWNER} — a caller that is no service. */
  static ExtractableResponse<?> commissionClient(String contextKind, String contextId) {
    return given()
        .contentType(ContentType.JSON)
        .header("Authorization", basic(OWNER, OWNER_SECRET))
        .body("{\"contextKind\":\"" + contextKind + "\",\"contextId\":\"" + contextId + "\"}")
        .when()
        .post("/idp/api/clients")
        .then()
        .statusCode(201)
        .extract();
  }

  private static ValidatableResponse delete(String authorization, String tokenId) {
    return given()
        .header("Authorization", authorization)
        .when()
        .delete("/idp/api/tokens/" + tokenId)
        .then();
  }

  private static List<String> listedIds(String caller, String secret, String contextKind) {
    return given()
        .header("Authorization", basic(caller, secret))
        .when()
        .get("/idp/api/tokens")
        .then()
        .statusCode(200)
        .extract()
        .path("findAll { it.contextKind == '" + contextKind + "' }.tokenId");
  }

  static String basic(String clientId, String secret) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }
}
