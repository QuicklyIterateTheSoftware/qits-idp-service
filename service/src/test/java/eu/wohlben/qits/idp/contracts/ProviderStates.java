package eu.wohlben.qits.idp.contracts;

import eu.wohlben.qits.idp.control.ClientSecret;
import eu.wohlben.qits.idp.control.CommissionedTokens;
import eu.wohlben.qits.idp.control.Devices;
import eu.wohlben.qits.idp.control.DynamicClients;
import eu.wohlben.qits.idp.control.PublicClients;
import eu.wohlben.qits.idp.control.PublicClients.PublicClient;
import eu.wohlben.qits.idp.control.RegisterTokens;
import eu.wohlben.qits.idp.control.ServiceClients;
import eu.wohlben.qits.idp.control.ServiceClientsAccess;
import eu.wohlben.qits.idp.control.Sessions;
import eu.wohlben.qits.idp.control.SigningKeys;
import eu.wohlben.qits.idp.control.TokenService;
import eu.wohlben.qits.idp.control.UnclaimedServiceClientCollector;
import eu.wohlben.qits.idp.control.Users;
import eu.wohlben.qits.idp.control.WorkstationCredentials;
import eu.wohlben.qits.idp.entity.IdpAuthorizationCode;
import eu.wohlben.qits.idp.entity.IdpDynamicClient;
import eu.wohlben.qits.idp.entity.IdpServiceClient;
import eu.wohlben.qits.idp.entity.IdpSigningKey;
import eu.wohlben.qits.idp.entity.IdpSigningKeyStatus;
import eu.wohlben.qits.idp.entity.IdpToken;
import eu.wohlben.qits.idp.entity.IdpUser;
import eu.wohlben.qits.idp.entity.IdpUserRole;
import eu.wohlben.qits.idp.entity.IdpWorkstationRefreshToken;
import eu.wohlben.qits.idp.persistence.IdpAuthorizationCodeRepository;
import eu.wohlben.qits.idp.persistence.IdpDynamicClientRepository;
import eu.wohlben.qits.idp.persistence.IdpServiceClientRepository;
import eu.wohlben.qits.idp.persistence.IdpSigningKeyRepository;
import eu.wohlben.qits.idp.persistence.IdpTokenRepository;
import eu.wohlben.qits.idp.persistence.IdpUserRepository;
import eu.wohlben.qits.idp.persistence.IdpWebAuthnCredentialRepository;
import eu.wohlben.qits.idp.persistence.IdpWorkstationRefreshTokenRepository;
import io.quarkus.narayana.jta.QuarkusTransaction;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Supplier;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.consumer.InvalidJwtException;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;

/**
 * <b>The provider states qits-idp answers for</b>: a state name → a setup that seeds what the state
 * names and returns its parameters. The same shape as qits-githost-service's and
 * qits-projects-service's.
 *
 * <p>Two callers. {@link GoldenMasterRecordingTest} runs a state before recording each operation
 * that names it, and {@code ConsumerPactVerificationTest}'s {@code @State} methods delegate here.
 *
 * <p><b>The caller.</b> Every door a service calls here authenticates with HTTP Basic of a service
 * client holding {@code qits:system}. Each state names that caller in its {@code authorization}
 * param: {@value #CALLER}, which the suite adopts at start from {@code
 * src/test/resources/application.properties} with a fixed secret, so the header is the same on
 * every run. A consumer pact sends its own credential; it declares the header with a
 * provider-state generator on {@code ${authorization}}, so verification sends this one.
 *
 * <p><b>Every state but one assumes nothing about the database.</b> The suite shares one store, so
 * every row a state makes has a fresh id, and the recorder keeps only the list entries a state
 * {@linkplain Setup#created created}. The exception is {@value #A_SERVICE_CLIENT_NOTHING_CLAIMS}:
 * the collection it sets up judges every service client there is, so it deletes the ones the suite
 * did not adopt at start before it seeds its own.
 */
@ApplicationScoped
public class ProviderStates {

  public static final String A_SERVICE_CLIENT_WITH_THE_SYSTEM_ROLE =
      "a service client with the system role";
  public static final String A_SERVICE_CLIENT_WHOSE_STATED_GIT_REFS_ARE_REFUSED =
      "a service client whose stated Git refs are refused";
  public static final String A_PUBLISHED_SIGNING_KEY = "a published signing key";
  public static final String A_COMMISSIONED_CLIENT = "a commissioned client";
  public static final String NO_COMMISSIONED_CLIENT_WITH_THE_GIVEN_ID =
      "no commissioned client with the given id";
  public static final String A_COMMISSIONED_TOKEN = "a commissioned token";
  public static final String A_COMMISSIONED_TOKEN_THAT_WAS_DELETED =
      "a commissioned token that was deleted";
  public static final String A_SIGNED_IN_PERSON = "a signed-in person";
  public static final String A_REMEMBERED_DEVICE = "a remembered device";
  public static final String A_REGISTERED_PASSKEY = "a registered passkey";
  public static final String A_DATABASE_SERVICE_CLIENT = "a database service client";

  /** A service client, read by a person's CLI bearer holding {@code qits:admin} (qits-2531). */
  public static final String A_DATABASE_SERVICE_CLIENT_READ_BY_AN_ADMIN_SIGNED_IN_TO_THE_CLI =
      "a database service client, read by an admin signed in to the CLI";
  public static final String NO_SERVICE_CLIENT_WITH_THE_GIVEN_ID =
      "no service client with the given id";
  public static final String A_SERVICE_CLIENT_NOTHING_CLAIMS = "a service client nothing claims";
  public static final String A_SERVICE_CLIENT_NOTHING_CLAIMS_CALLING_WITH_ITS_BEARER =
      "a service client nothing claims, calling with its bearer";
  public static final String A_COMMISSIONED_CLIENT_HANDING_ITSELF_BACK =
      "a commissioned client handing itself back";
  public static final String AN_AUTHORIZATION_CODE_ISSUED_TO_THE_CLI =
      "an authorization code issued to the CLI";
  public static final String AN_AUTHORIZATION_CODE_ISSUED_TO_THE_CLI_FOR_THE_CONNECT_PAGE =
      "an authorization code issued to the CLI for the connect page";
  public static final String AN_AUTHORIZATION_CODE_ISSUED_TO_THE_GIT_CLIENT =
      "an authorization code issued to the git client";
  public static final String A_SESSION_TO_REFRESH = "a session to refresh";
  public static final String A_GIT_SESSION_TO_REFRESH = "a git session to refresh";
  public static final String A_SERVICE_CLIENT_CALLING_ITS_PEERS =
      "a service client calling its peers";
  public static final String A_SERVICE_CLIENT_PRESENTING_A_WRONG_SECRET =
      "a service client presenting a wrong secret";
  public static final String NO_COMMISSIONED_TOKEN_WITH_THE_GIVEN_ID =
      "no commissioned token with the given id";
  public static final String NO_SESSION_WITH_THE_GIVEN_TOKEN = "no session with the given token";
  public static final String NO_SESSION_WITH_THE_GIVEN_REFRESH_TOKEN =
      "no session with the given refresh token";
  public static final String AN_ADMIN_SIGNED_IN_TO_THE_CLI = "an admin signed in to the CLI";

  /**
   * A person's CLI bearer whose account holds no role (qits-2725): the caller the configuring
   * reads refuse with 403, which the toggles rule editor pacts as "type the ids instead".
   */
  public static final String A_PERSON_WITHOUT_THE_ADMIN_ROLE_SIGNED_IN_TO_THE_CLI =
      "a person without the admin role signed in to the CLI";
  public static final String NO_USER_WITH_THE_GIVEN_NAME = "no user with the given name";

  /**
   * A person, and a platform service's own {@code qits:system} bearer (qits-2999): the caller that
   * resolves a subject to the user name its events carry (epic qits-2909).
   */
  public static final String A_PERSON_LISTED_BY_A_SERVICE_CLIENT_CALLING_WITH_ITS_BEARER =
      "a person, listed by a service client calling with its bearer";
  public static final String AN_UNSPENT_REGISTER_TOKEN = "an unspent register token";
  public static final String NO_REGISTER_TOKEN_WITH_THE_GIVEN_VALUE =
      "no register token with the given value";
  public static final String A_PERSON_WITH_A_PASSWORD = "a person with a password";
  public static final String A_BROWSER_RETURNING_TO_A_PLATFORM_HOST =
      "a browser returning to a platform host";
  public static final String A_PERSON_SIGNED_IN_TO_THE_CLI_AND_TO_GIT =
      "a person signed in to the CLI and to git";

  // --- the token exchange (RFC 8693, epic qits-2523): what qits-egress's pact needs ------------
  public static final String A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_A_PERSONS_TOKEN =
      "a token-exchange actor exchanging a person's token";
  public static final String A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_A_COMMISSIONED_TOKEN =
      "a token-exchange actor exchanging a commissioned token";
  public static final String A_CLIENT_THAT_IS_NO_TOKEN_EXCHANGE_ACTOR =
      "a client that is no token-exchange actor";
  public static final String A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_AN_EXCHANGED_TOKEN =
      "a token-exchange actor exchanging an exchanged token";

  // --- one state per commissioner's body (qits-1149 round 3) -----------------------------------
  // A consumer binds a commission by replaying the recorded body exactly, so each caller whose body
  // differs gets its own recording. The values that vary between calls are the state's params.

  public static final String A_CI_RUNNER_BEING_COMMISSIONED = "a ci runner being commissioned";
  public static final String A_CI_RUNNERS_REGISTRATION_TOKEN_BEING_COMMISSIONED =
      "a ci runner's registration token being commissioned";
  public static final String A_CI_RUNS_TOKEN_BEING_COMMISSIONED =
      "a ci run's token being commissioned";
  public static final String A_CI_RUNS_TOKEN_BEING_COMMISSIONED_WITHOUT_A_GIT_SCOPE =
      "a ci run's token being commissioned without a Git scope";

  /**
   * qits-release's automation publish step (qits-3509): a {@code ci-run} token bound to one project
   * that may push only its own {@code refs/heads/rel/<request>/auto/<kind>} branch.
   */
  public static final String A_RELEASE_STEPS_TOKEN_BEING_COMMISSIONED_TO_PUSH_ITS_AUTOMATION_BRANCH =
      "a release step's token being commissioned to push its automation branch";

  /**
   * qits-release's checkout step as it will ask once the githost checks it (qits-3509): one
   * project, one repository, no branch, and an expiry.
   */
  public static final String A_RELEASE_STEPS_TOKEN_BEING_COMMISSIONED_TO_READ_ONE_REPOSITORY =
      "a release step's token being commissioned to read one repository";

  /** qits-release's checkout step (qits-3509): a token that pushes nothing and expires. */
  public static final String A_RELEASE_STEPS_TOKEN_BEING_COMMISSIONED_TO_EXPIRE =
      "a release step's token being commissioned to expire";
  public static final String A_WORKSPACES_CLIENT_BEING_COMMISSIONED =
      "a workspace's client being commissioned";
  public static final String A_WORKSPACES_CLIENT_WHOSE_STATED_GIT_REFS_ARE_REFUSED =
      "a workspace's client whose stated Git refs are refused";
  public static final String A_WORKSPACES_CLIENT_BEING_COMMISSIONED_TO_PUSH_NOTHING =
      "a workspace's client being commissioned to push nothing";
  public static final String A_WORKSPACES_TOKEN_BEING_COMMISSIONED =
      "a workspace's token being commissioned";
  public static final String A_WORKSPACES_TOKEN_WHOSE_STATED_GIT_REFS_ARE_REFUSED =
      "a workspace's token whose stated Git refs are refused";
  public static final String A_WORKSPACES_TOKEN_BEING_COMMISSIONED_TO_PUSH_NOTHING =
      "a workspace's token being commissioned to push nothing";
  public static final String AN_AGENTS_TOKEN_BEING_COMMISSIONED =
      "an agent's token being commissioned";
  public static final String AN_AGENTS_TOKEN_WHOSE_STATED_GIT_REFS_ARE_REFUSED =
      "an agent's token whose stated Git refs are refused";
  public static final String AN_AGENTS_TOKEN_BEING_COMMISSIONED_TO_PUSH_NOTHING =
      "an agent's token being commissioned to push nothing";
  public static final String A_WORKSPACE_RUNNER_BEING_COMMISSIONED =
      "a workspace runner being commissioned";
  public static final String A_WORKSPACE_RUNNERS_REGISTRATION_TOKEN_BEING_COMMISSIONED =
      "a workspace runner's registration token being commissioned";
  public static final String A_REFINEMENTS_CLIENT_BEING_COMMISSIONED =
      "a refinement's client being commissioned";
  public static final String A_FRONT_DESKS_TOKEN_BEING_COMMISSIONED =
      "a front desk's token being commissioned";
  public static final String A_PROJECT_AGENTS_TOKEN_BEING_COMMISSIONED =
      "a project agent's token being commissioned";

  /** The calling service client: adopted at start, holds {@code qits:system}. */
  static final String CALLER = "test-broad";

  private static final String CALLER_SECRET = "test-broad-secret";

  /**
   * A project-agent's context id, {@code <project>-<agent>} (qits-2518): fixed, since it is also
   * what the commission's subject is built from verbatim — {@value #PROJECT_AGENT_SUBJECT} — and
   * that subject is the one thing a consumer's pact can bind to ahead of time.
   */
  static final String PROJECT_AGENT_CONTEXT_ID = "qits-developer";

  /** {@code CommissionedTokens.SUBJECT_PREFIX + "project-agent-" + }{@link #PROJECT_AGENT_CONTEXT_ID}. */
  static final String PROJECT_AGENT_SUBJECT = "tok-project-agent-" + PROJECT_AGENT_CONTEXT_ID;

  /**
   * The token-exchange actor: the shipped default of {@code qits.idp.token-exchange.actors} with
   * {@code QITS_ENVIRONMENT} unset, the suite's case — so no config line makes it one. Seeded as a
   * service client with {@link #EXCHANGE_ACTOR_SECRET}, fixed so its Basic header records stably.
   */
  static final String EXCHANGE_ACTOR = "dev-qits-egress";

  static final String EXCHANGE_ACTOR_SECRET = "dev-qits-egress-secret";

  /** The context every commission here names. */
  static final String CONTEXT_KIND = "contract";

  static final String CONTEXT_ID = "run-1";

  /**
   * {@value #A_COMMISSIONED_CLIENT_HANDING_ITSELF_BACK}'s pair: the shape of a commissioned id and
   * secret (22 random characters, 43 for the secret), spelled as {@value #A_COMMISSIONED_CLIENT}'s
   * frozen pair reads.
   */
  static final String HANDBACK_CLIENT_ID =
      DynamicClients.ID_PREFIX + CONTEXT_KIND + "-" + CONTEXT_ID + "-0000000000000000000001";

  static final String HANDBACK_SECRET = "0000000000000000000000000000000000000000002";

  /**
   * The PKCE verifier of every authorization code a state makes: fixed, so a consumer sends the
   * same one. The code itself is random and comes back as the state's {@code code} param.
   */
  static final String CODE_VERIFIER = "contract-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";

  /** {@link #CODE_VERIFIER}'s S256 challenge. */
  static final String CODE_CHALLENGE = s256(CODE_VERIFIER);

  /** The loopback callback every authorization code here is bound to. */
  static final String REDIRECT_URI = "http://127.0.0.1:53682/callback";

  /**
   * The CLI's connect page, {@code <idp>/connect/cli}, as {@code qits login} names it: the code
   * page this idp serves under the endpoint base its discovery document advertises (with nothing
   * configured, {@code http://dev-qits-idp:8080/idp}). Written out rather than read off {@code
   * Issuer}, so the recorded param is the same whatever environment the suite runs in; a consumer
   * names it with a provider-state generator, because its own idp address is a mock server's.
   */
  static final String CLI_PAGE_URI = "http://dev-qits-idp:8080/idp/connect/cli";

  /**
   * A Git ref the idp refuses in any list: outside {@code refs/heads/} ({@code GitRefs}). A
   * commission that states it answers 400 {@code invalid_request}, whatever else it says.
   */
  static final String REFUSED_GIT_REF = "refs/tags/contract";

  /** The Git ref a commissioner's stated list names: a branch, as every list entry must be. */
  static final String GIT_REF = "refs/heads/ticket/contract";

  /** The branch qits-release's publish step pushes: {@code rel/<request qid>/auto/<kind>}. */
  static final String RELEASE_AUTOMATION_REF = "refs/heads/rel/qits-idp-service-rr-268/auto/openapi";

  /** qits-release's context id for a step's token: {@code <work key>-<owner ref>}. */
  static final String RELEASE_STEP_CONTEXT_ID = "rel-qits-idp-service-rr-268-step-9-1";

  /** A workspace's row id, as qits-workspaces-service names its commission's context. */
  static final String WORKSPACE_ID = "7";

  /** A refinement's row id, as qits-projects-service names its commission's context. */
  static final String REFINEMENT_ID = "41";

  /** The password every password-holding state sets, and every password a recording sends. */
  static final String PASSWORD = "contract-password";

  /**
   * A private application host the return-host rule admits with no domain stated: {@code
   * <app>.qits.localhost:8080} (qits-3523; an env label is no longer admitted).
   */
  static final String RETURN_HOST = "ci.qits.localhost:8080";

  /** The path a browser returns to; nothing in it needs URL-encoding in a query. */
  static final String RETURN_PATH = "/ci/runs";

  /** The audience a refresh names; the idp accepts and ignores it (qits-163). */
  static final String AUDIENCE = "qits-platform";

  /** The service clients the suite adopts at start (src/test/resources/application.properties). */
  private static final Set<String> ADOPTED =
      Set.of("prod-qits-workspaces", "test-broad", "test-narrow", "test-audienceless", "test-role-thief");

  /** What every commissioned token value begins with ({@code TokenValue.PREFIX}). */
  private static final String TOKEN_PREFIX = "qits_tok_";

  /**
   * What a state hands back.
   *
   * @param params its parameters, keys sorted. A UUID's frozen number in a param — the whole value
   *     or embedded in it — is sticky to the committed {@code golden-masters/index.json} ({@link
   *     Freezer#seed(Map, Map)}): adding or removing a param never renumbers the others
   * @param uniqueTokens random values the state put into names, frozen by {@link Freezer}
   * @param created the values that mark an entry this state created, for the list filter
   */
  public record Setup(Map<String, String> params, List<String> uniqueTokens, List<String> created) {}

  @Inject DynamicClients dynamicClients;
  @Inject CommissionedTokens commissionedTokens;
  @Inject ServiceClients serviceClients;
  @Inject Sessions sessions;
  @Inject Devices devices;
  @Inject SigningKeys signingKeys;
  @Inject IdpUserRepository users;
  @Inject IdpServiceClientRepository serviceClientRows;
  @Inject IdpSigningKeyRepository signingKeyRows;
  @Inject PublicClients publicClients;
  @Inject WorkstationCredentials workstations;
  @Inject TokenService tokenService;
  @Inject RegisterTokens registerTokens;
  @Inject IdpDynamicClientRepository dynamicClientRows;
  @Inject IdpAuthorizationCodeRepository codeRows;
  @Inject Users accounts;
  @Inject IdpWorkstationRefreshTokenRepository refreshTokenRows;
  @Inject IdpWebAuthnCredentialRepository credentialRows;
  @Inject IdpTokenRepository tokenRows;

  private final Map<String, Supplier<Setup>> states = new LinkedHashMap<>();

  public ProviderStates() {
    states.put(A_SERVICE_CLIENT_WITH_THE_SYSTEM_ROLE, this::aServiceClientWithTheSystemRole);
    states.put(
        A_SERVICE_CLIENT_WHOSE_STATED_GIT_REFS_ARE_REFUSED,
        this::aServiceClientWhoseStatedGitRefsAreRefused);
    states.put(A_PUBLISHED_SIGNING_KEY, this::aPublishedSigningKey);
    states.put(A_COMMISSIONED_CLIENT, this::aCommissionedClient);
    states.put(NO_COMMISSIONED_CLIENT_WITH_THE_GIVEN_ID, this::noCommissionedClientWithTheGivenId);
    states.put(A_COMMISSIONED_TOKEN, this::aCommissionedToken);
    states.put(A_COMMISSIONED_TOKEN_THAT_WAS_DELETED, this::aCommissionedTokenThatWasDeleted);
    states.put(A_SIGNED_IN_PERSON, this::aSignedInPerson);
    states.put(A_REMEMBERED_DEVICE, this::aRememberedDevice);
    states.put(A_REGISTERED_PASSKEY, this::aRegisteredPasskey);
    states.put(A_DATABASE_SERVICE_CLIENT, this::aDatabaseServiceClient);
    states.put(
        A_DATABASE_SERVICE_CLIENT_READ_BY_AN_ADMIN_SIGNED_IN_TO_THE_CLI,
        this::aDatabaseServiceClientReadByAnAdminSignedInToTheCli);
    states.put(NO_SERVICE_CLIENT_WITH_THE_GIVEN_ID, this::noServiceClientWithTheGivenId);
    states.put(A_SERVICE_CLIENT_NOTHING_CLAIMS, this::aServiceClientNothingClaims);
    states.put(
        A_SERVICE_CLIENT_NOTHING_CLAIMS_CALLING_WITH_ITS_BEARER,
        this::aServiceClientNothingClaimsCallingWithItsBearer);
    states.put(
        A_COMMISSIONED_CLIENT_HANDING_ITSELF_BACK, this::aCommissionedClientHandingItselfBack);
    states.put(
        AN_AUTHORIZATION_CODE_ISSUED_TO_THE_CLI, () -> anAuthorizationCode(true, REDIRECT_URI));
    states.put(
        AN_AUTHORIZATION_CODE_ISSUED_TO_THE_CLI_FOR_THE_CONNECT_PAGE,
        () -> anAuthorizationCode(true, CLI_PAGE_URI));
    states.put(
        AN_AUTHORIZATION_CODE_ISSUED_TO_THE_GIT_CLIENT,
        () -> anAuthorizationCode(false, REDIRECT_URI));
    states.put(A_SESSION_TO_REFRESH, () -> aSessionToRefresh(true));
    states.put(A_GIT_SESSION_TO_REFRESH, () -> aSessionToRefresh(false));
    states.put(A_SERVICE_CLIENT_CALLING_ITS_PEERS, this::aServiceClientCallingItsPeers);
    states.put(
        A_SERVICE_CLIENT_PRESENTING_A_WRONG_SECRET, this::aServiceClientPresentingAWrongSecret);
    states.put(NO_COMMISSIONED_TOKEN_WITH_THE_GIVEN_ID, this::noCommissionedTokenWithTheGivenId);
    states.put(NO_SESSION_WITH_THE_GIVEN_TOKEN, this::noSessionWithTheGivenToken);
    states.put(
        NO_SESSION_WITH_THE_GIVEN_REFRESH_TOKEN, this::noSessionWithTheGivenRefreshToken);
    states.put(AN_ADMIN_SIGNED_IN_TO_THE_CLI, this::anAdminSignedInToTheCli);
    states.put(
        A_PERSON_WITHOUT_THE_ADMIN_ROLE_SIGNED_IN_TO_THE_CLI,
        this::aPersonWithoutTheAdminRoleSignedInToTheCli);
    states.put(NO_USER_WITH_THE_GIVEN_NAME, this::noUserWithTheGivenName);
    states.put(
        A_PERSON_LISTED_BY_A_SERVICE_CLIENT_CALLING_WITH_ITS_BEARER,
        this::aPersonListedByAServiceClientCallingWithItsBearer);
    states.put(AN_UNSPENT_REGISTER_TOKEN, this::anUnspentRegisterToken);
    states.put(
        NO_REGISTER_TOKEN_WITH_THE_GIVEN_VALUE, this::noRegisterTokenWithTheGivenValue);
    states.put(A_PERSON_WITH_A_PASSWORD, this::aPersonWithAPassword);
    states.put(
        A_BROWSER_RETURNING_TO_A_PLATFORM_HOST, this::aBrowserReturningToAPlatformHost);
    states.put(
        A_PERSON_SIGNED_IN_TO_THE_CLI_AND_TO_GIT, this::aPersonSignedInToTheCliAndToGit);
    states.put(
        A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_A_PERSONS_TOKEN, this::anActorExchangingAPersonsToken);
    states.put(
        A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_A_COMMISSIONED_TOKEN,
        this::anActorExchangingACommissionedToken);
    states.put(
        A_CLIENT_THAT_IS_NO_TOKEN_EXCHANGE_ACTOR, this::aClientThatIsNoTokenExchangeActor);
    states.put(
        A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_AN_EXCHANGED_TOKEN,
        this::anActorExchangingAnExchangedToken);
    // The commissioners: each the caller and the context its body names.
    states.put(A_CI_RUNNER_BEING_COMMISSIONED, () -> commissioning("runnerId", uuid()));
    states.put(
        A_CI_RUNNERS_REGISTRATION_TOKEN_BEING_COMMISSIONED,
        () -> commissioning("runnerId", uuid()));
    states.put(
        A_CI_RUNS_TOKEN_BEING_COMMISSIONED,
        () -> commissioning("runId", uuid(), "gitRef", GIT_REF));
    states.put(
        A_CI_RUNS_TOKEN_BEING_COMMISSIONED_WITHOUT_A_GIT_SCOPE,
        () -> commissioning("runId", uuid()));
    states.put(
        A_RELEASE_STEPS_TOKEN_BEING_COMMISSIONED_TO_READ_ONE_REPOSITORY,
        () ->
            commissioning(
                "contextId", RELEASE_STEP_CONTEXT_ID, "projectId", uuid(), "repositoryId", uuid()));
    states.put(
        A_RELEASE_STEPS_TOKEN_BEING_COMMISSIONED_TO_EXPIRE,
        () -> commissioning("contextId", RELEASE_STEP_CONTEXT_ID, "projectId", uuid()));
    states.put(
        A_RELEASE_STEPS_TOKEN_BEING_COMMISSIONED_TO_PUSH_ITS_AUTOMATION_BRANCH,
        () ->
            commissioning(
                "contextId",
                RELEASE_STEP_CONTEXT_ID,
                "projectId",
                uuid(),
                "gitRef",
                RELEASE_AUTOMATION_REF));
    for (String state :
        List.of(
            A_WORKSPACES_CLIENT_BEING_COMMISSIONED,
            A_WORKSPACES_CLIENT_BEING_COMMISSIONED_TO_PUSH_NOTHING,
            A_WORKSPACES_TOKEN_BEING_COMMISSIONED,
            A_WORKSPACES_TOKEN_BEING_COMMISSIONED_TO_PUSH_NOTHING)) {
      states.put(
          state,
          () ->
              commissioning(
                  "workspaceId", WORKSPACE_ID, "projectId", uuid(), "gitRef", GIT_REF));
    }
    for (String state :
        List.of(
            A_WORKSPACES_CLIENT_WHOSE_STATED_GIT_REFS_ARE_REFUSED,
            A_WORKSPACES_TOKEN_WHOSE_STATED_GIT_REFS_ARE_REFUSED)) {
      states.put(
          state,
          () ->
              commissioning(
                  "workspaceId", WORKSPACE_ID, "projectId", uuid(),
                  "refusedGitRef", REFUSED_GIT_REF));
    }
    states.put(
        AN_AGENTS_TOKEN_BEING_COMMISSIONED,
        () -> commissioning("agentId", uuid(), "projectId", uuid(), "gitRef", GIT_REF));
    states.put(
        AN_AGENTS_TOKEN_BEING_COMMISSIONED_TO_PUSH_NOTHING,
        () -> commissioning("agentId", uuid(), "projectId", uuid(), "gitRef", GIT_REF));
    states.put(
        AN_AGENTS_TOKEN_WHOSE_STATED_GIT_REFS_ARE_REFUSED,
        () ->
            commissioning(
                "agentId", uuid(), "projectId", uuid(), "refusedGitRef", REFUSED_GIT_REF));
    states.put(A_WORKSPACE_RUNNER_BEING_COMMISSIONED, () -> commissioning("runnerId", uuid()));
    states.put(
        A_WORKSPACE_RUNNERS_REGISTRATION_TOKEN_BEING_COMMISSIONED,
        () -> commissioning("runnerId", uuid()));
    states.put(
        A_REFINEMENTS_CLIENT_BEING_COMMISSIONED,
        () -> commissioning("refinementId", REFINEMENT_ID, "projectId", uuid()));
    states.put(A_FRONT_DESKS_TOKEN_BEING_COMMISSIONED, () -> commissioning("projectId", uuid()));
    states.put(
        A_PROJECT_AGENTS_TOKEN_BEING_COMMISSIONED, this::aProjectAgentsTokenBeingCommissioned);
  }

  /** Every state name this provider answers for. */
  public Set<String> names() {
    return Collections.unmodifiableSet(states.keySet());
  }

  /** Runs the named state; an unknown name is a programming error, not an empty state. */
  public Setup setUp(String state) {
    Supplier<Setup> setup = states.get(state);
    if (setup == null) {
      throw new IllegalArgumentException(
          "No provider state '" + state + "' — this provider answers for " + states.keySet());
    }
    return setup.get();
  }

  /** {@link #setUp} for a pact {@code @State} method, which returns only the params. */
  public Map<String, String> params(String state) {
    return setUp(state).params();
  }

  /**
   * {@value #A_COMMISSIONED_CLIENT} as a consumer's pact states it, for verification.
   *
   * <p>A commissioned client's id and secret are random, so a consumer can only send the ones the
   * state hands back. A consumer that names them with provider-state generators gets this state's
   * fresh pair either way; one that sends the form literally (the daemons' pacts do: a form body
   * carries no generator there) sends the frozen pair its params state. When those params name a
   * {@code dyn-} id and a secret, this commissions exactly that client — the same row a commission
   * leaves, owned by {@value #CALLER} — so the state the consumer describes is the state it gets.
   */
  public Map<String, String> commissionedClientAsStated(Map<String, ?> stated) {
    Object id = stated == null ? null : stated.get("clientId");
    Object secret = stated == null ? null : stated.get("clientSecret");
    if (!(id instanceof String clientId)
        || !clientId.startsWith(DynamicClients.ID_PREFIX)
        || !(secret instanceof String clientSecret)
        || clientSecret.isEmpty()) {
      return params(A_COMMISSIONED_CLIENT);
    }
    seedCommissionedClient(clientId, clientSecret);
    return commissionedClientParams(clientId, clientSecret);
  }

  /**
   * {@value #A_COMMISSIONED_CLIENT_HANDING_ITSELF_BACK} as a consumer's pact states it: a {@code
   * dyn-} id and secret in its params are the client seeded, and its {@code authorization} is that
   * pair's own Basic. Without them it is the ordinary state.
   */
  public Map<String, String> commissionedClientHandingItselfBackAsStated(Map<String, ?> stated) {
    String clientId = statedString(stated, "clientId");
    String clientSecret = statedString(stated, "clientSecret");
    if (clientId == null
        || !clientId.startsWith(DynamicClients.ID_PREFIX)
        || clientSecret == null) {
      return params(A_COMMISSIONED_CLIENT_HANDING_ITSELF_BACK);
    }
    return handingItselfBack(clientId, clientSecret).params();
  }

  /** A {@code dyn-} client of exactly this id and secret, owned by {@link #CALLER}. */
  private void seedCommissionedClient(String clientId, String clientSecret) {
    // Evicts the cache too, so a row an earlier interaction seeded is not answered from it.
    dynamicClients.decommission(clientId, CALLER);
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              IdpDynamicClient row = new IdpDynamicClient();
              row.clientId = clientId;
              row.secretHash = ClientSecret.hash(clientSecret);
              row.owner = CALLER;
              row.contextKind = CONTEXT_KIND;
              row.contextId = CONTEXT_ID;
              row.createdAt = Instant.now();
              dynamicClientRows.persist(row);
            });
  }

  /**
   * {@value #AN_AUTHORIZATION_CODE_ISSUED_TO_THE_CLI}, {@value
   * #AN_AUTHORIZATION_CODE_ISSUED_TO_THE_CLI_FOR_THE_CONNECT_PAGE} or {@value
   * #AN_AUTHORIZATION_CODE_ISSUED_TO_THE_GIT_CLIENT} as a consumer's pact states it, for
   * verification.
   *
   * <p>The same reasoning as {@link #commissionedClientAsStated}: a code is random, and a consumer
   * that sends the token form literally (the two CLIs' pacts do: a form body carries no generator
   * there) sends the frozen {@code code} its params state. When the params name a {@code code},
   * this issues exactly that code — the row {@code GET /idp/authorize} leaves, for a fresh person,
   * bound to the stated {@code redirectUri} and to the stated {@code codeVerifier}'s challenge — so
   * the state the consumer describes is the state it gets. An earlier interaction's row of the same
   * value (spent, by then) is replaced. Without a stated code it is the ordinary state.
   */
  public Map<String, String> authorizationCodeAsStated(String state, Map<String, ?> stated) {
    boolean cli = !AN_AUTHORIZATION_CODE_ISSUED_TO_THE_GIT_CLIENT.equals(state);
    String fallbackUri =
        AN_AUTHORIZATION_CODE_ISSUED_TO_THE_CLI_FOR_THE_CONNECT_PAGE.equals(state)
            ? CLI_PAGE_URI
            : REDIRECT_URI;
    String code = statedString(stated, "code");
    if (code == null) {
      return params(state);
    }
    String redirectUri = orElse(statedString(stated, "redirectUri"), fallbackUri);
    String verifier = orElse(statedString(stated, "codeVerifier"), CODE_VERIFIER);
    PublicClient client = cli ? publicClients.cli() : publicClients.workstation();
    UUID person = person();
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              codeRows.delete("codeHash", ClientSecret.hash(code));
              Instant now = Instant.now();
              IdpAuthorizationCode row = new IdpAuthorizationCode();
              row.id = UUID.randomUUID();
              row.codeHash = ClientSecret.hash(code);
              row.clientId = client.id();
              row.userId = person;
              row.redirectUri = redirectUri;
              row.codeChallenge = s256(verifier);
              row.createdAt = now;
              row.expiresAt = now.plus(client.authorizationCodeTtl());
              codeRows.persist(row);
            });
    return params(
        "clientId", client.id(),
        "code", code,
        "codeVerifier", verifier,
        "redirectUri", redirectUri);
  }

  /**
   * {@value #A_SESSION_TO_REFRESH} or {@value #A_GIT_SESSION_TO_REFRESH} as a consumer's pact
   * states it, for verification: when the params name a {@code refreshToken}, this starts a live
   * refresh family holding exactly that value for a fresh person — what a spent code leaves —
   * replacing an earlier interaction's row of the same value (rotated away, by then). Without a
   * stated value it is the ordinary state. See {@link #authorizationCodeAsStated}.
   */
  public Map<String, String> sessionToRefreshAsStated(String state, Map<String, ?> stated) {
    boolean cli = A_SESSION_TO_REFRESH.equals(state);
    String refreshToken = statedString(stated, "refreshToken");
    if (refreshToken == null) {
      return params(state);
    }
    PublicClient client = cli ? publicClients.cli() : publicClients.workstation();
    UUID person = person();
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              refreshTokenRows.delete("tokenHash", ClientSecret.hash(refreshToken));
              Instant now = Instant.now();
              IdpWorkstationRefreshToken row = new IdpWorkstationRefreshToken();
              row.id = UUID.randomUUID();
              row.familyId = UUID.randomUUID();
              row.clientId = client.id();
              row.tokenHash = ClientSecret.hash(refreshToken);
              row.userId = person;
              row.createdAt = now;
              row.expiresAt = now.plus(Duration.ofDays(1));
              refreshTokenRows.persist(row);
            });
    Map<String, String> params = params("clientId", client.id(), "refreshToken", refreshToken);
    return cli ? params : with(params, "audience", AUDIENCE);
  }

  private static String statedString(Map<String, ?> stated, String key) {
    Object value = stated == null ? null : stated.get(key);
    return value instanceof String text && !text.isEmpty() ? text : null;
  }

  private static String orElse(String value, String fallback) {
    return value != null ? value : fallback;
  }

  /** The state's slug: lower-cased, every run of non-alphanumerics replaced by {@code -}. */
  public static String slug(String state) {
    return state.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-");
  }

  /** The {@code Authorization} header of {@link #CALLER}. */
  static String callerAuthorization() {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((CALLER + ":" + CALLER_SECRET).getBytes(StandardCharsets.UTF_8));
  }

  // --- the states ------------------------------------------------------------------------------

  /**
   * The caller itself. {@code clientSecret} is its fixed test secret, for a consumer that sends the
   * pair in the form rather than as Basic.
   */
  private Setup aServiceClientWithTheSystemRole() {
    return new Setup(with(caller(), "clientSecret", CALLER_SECRET), List.of(), List.of());
  }

  /**
   * The same caller, and {@code refusedGitRef}: a ref no list may hold ({@link #REFUSED_GIT_REF}).
   * The idp checks a stated list by its entries alone, so what makes a commission refused is what
   * it states; a consumer names the entry with a provider-state generator on {@code
   * ${refusedGitRef}}, and the commission it sends answers 400. Its retry with {@code gitRefs: []}
   * is an ordinary commission by a {@code qits:system} caller and answers 201.
   */
  private Setup aServiceClientWhoseStatedGitRefsAreRefused() {
    return new Setup(
        with(with(caller(), "clientSecret", CALLER_SECRET), "refusedGitRef", REFUSED_GIT_REF),
        List.of(),
        List.of());
  }

  /**
   * {@link ContractSigningKey} as the one signing key: every other key row is deleted and the cache
   * reloaded, so the JWKS is that key alone, with a real and stable modulus. It stays the active
   * key afterwards — it is a complete key pair, so every token minted later is signed and verified
   * as before, and the store still holds exactly one key.
   */
  private Setup aPublishedSigningKey() {
    if (!ContractSigningKey.KID.equals(signingKeys.signing().kid())
        || signingKeys.published().size() != 1) {
      QuarkusTransaction.requiringNew()
          .run(
              () -> {
                signingKeyRows.deleteAll();
                IdpSigningKey row = new IdpSigningKey();
                row.kid = ContractSigningKey.KID;
                row.algorithm = SigningKeys.ALGORITHM;
                row.status = IdpSigningKeyStatus.ACTIVE;
                row.privateKeyPem = pem("PRIVATE KEY", ContractSigningKey.PRIVATE_KEY);
                row.publicKeyPem = pem("PUBLIC KEY", ContractSigningKey.PUBLIC_KEY);
                row.createdAt = Instant.now();
                signingKeyRows.persist(row);
              });
      signingKeys.reload();
    }
    String kid = ContractSigningKey.KID;
    return new Setup(params("kid", kid), List.of(), List.of(kid));
  }

  private static String pem(String type, String base64) {
    return "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----\n";
  }

  /** A commissioned {@code dyn-} client and its secret, as a commissioner hands them out. */
  private Setup aCommissionedClient() {
    DynamicClients.Commissioned issued =
        dynamicClients.commission(CALLER, CONTEXT_KIND, CONTEXT_ID, null, null);
    String clientId = issued.client().clientId();
    return new Setup(
        commissionedClientParams(clientId, issued.secret()),
        List.of(randomSuffix(clientId), issued.secret()),
        List.of(clientId));
  }

  private static Map<String, String> commissionedClientParams(String clientId, String secret) {
    // clientSecret and secret are the same value: consumers asked for both names.
    return with(
        with(with(with(caller(), "clientId", clientId), "clientSecret", secret), "secret", secret),
        "audience",
        AUDIENCE);
  }

  /** A client id nothing ever commissions: commissioned ids end in 22 random characters. */
  private Setup noCommissionedClientWithTheGivenId() {
    Map<String, String> params = caller();
    params = with(params, "clientId", DynamicClients.ID_PREFIX + "contract-unknown");
    params = with(params, "clientSecret", "contract-unknown-secret");
    params = with(params, "secret", "contract-unknown-secret");
    return new Setup(with(params, "audience", AUDIENCE), List.of(), List.of());
  }

  /**
   * The caller as a peer-calling service mints: HTTP Basic and {@code audience} in the form, which
   * is how {@code quarkus-oidc-client} sends a {@code client_credentials} grant
   * ({@code credentials.secret} is {@code client_secret_basic}) and how the bootstrap CLI does.
   */
  private Setup aServiceClientCallingItsPeers() {
    return new Setup(with(caller(), "audience", AUDIENCE), List.of(), List.of());
  }

  /** The caller's id with a secret that is not its own: a rotated-away or mistyped secret. */
  private Setup aServiceClientPresentingAWrongSecret() {
    String authorization =
        "Basic "
            + Base64.getEncoder()
                .encodeToString(
                    (CALLER + ":not-" + CALLER_SECRET).getBytes(StandardCharsets.UTF_8));
    return new Setup(
        params("authorization", authorization, "callerClientId", CALLER, "audience", AUDIENCE),
        List.of(),
        List.of());
  }

  /** A token id and value nothing ever commissioned: the decommissioned or never-issued case. */
  private Setup noCommissionedTokenWithTheGivenId() {
    String tokenId = UUID.randomUUID().toString();
    return new Setup(
        with(with(caller(), "tokenId", tokenId), "token", TOKEN_PREFIX + "contract-unknown"),
        List.of(),
        List.of());
  }

  /** A session cookie value no sign-in opened: an expired or signed-out browser. */
  private Setup noSessionWithTheGivenToken() {
    return new Setup(
        with(caller(), "sessionToken", "contract-unknown-session"), List.of(), List.of());
  }

  /** The CLI's refresh token that no live session holds: spent, revoked or never issued. */
  private Setup noSessionWithTheGivenRefreshToken() {
    return new Setup(
        params(
            "clientId", publicClients.cli().id(), "refreshToken", "contract-unknown-refresh-token"),
        List.of(),
        List.of());
  }

  /**
   * A {@code qits:admin} person signed in to the CLI — {@code authorization} is their bearer, as
   * the CLI's login leaves it — and a second person, {@code username}, for the admin to list and
   * delete.
   *
   * <p><b>Those two are the only accounts</b>: every other one — what earlier tests and states
   * left, some without a role — is deleted first, so {@code GET /idp/api/users}, whose answer is
   * every account there is, lists exactly the people this state describes, whatever ran before it.
   */
  private Setup anAdminSignedInToTheCli() {
    for (Users.Summary account : accounts.list()) {
      accounts.delete(account.username());
    }
    Setup admin = adminBearer();
    UUID other = person();
    String username = "contract-" + other;
    return new Setup(
        with(admin.params(), "username", username), admin.uniqueTokens(), List.of(username));
  }

  /** {@value #A_PERSON_WITHOUT_THE_ADMIN_ROLE_SIGNED_IN_TO_THE_CLI}: an account with no role. */
  private Setup aPersonWithoutTheAdminRoleSignedInToTheCli() {
    UUID id = UUID.randomUUID();
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              IdpUser row = new IdpUser();
              row.id = id;
              row.username = "contract-" + id;
              row.createdAt = Instant.now();
              users.persist(row);
            });
    String bearer = tokenService.cli(id).accessToken();
    return new Setup(
        params("authorization", "Bearer " + bearer, "userId", id.toString()),
        List.of(bearer),
        List.of(id.toString()));
  }

  /**
   * {@value #A_PERSON_LISTED_BY_A_SERVICE_CLIENT_CALLING_WITH_ITS_BEARER}: an account with no role,
   * and {@value #CALLER}'s bearer minted by client credentials.
   */
  private Setup aPersonListedByAServiceClientCallingWithItsBearer() {
    UUID id = UUID.randomUUID();
    String username = "contract-" + id;
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              IdpUser row = new IdpUser();
              row.id = id;
              row.username = username;
              row.createdAt = Instant.now();
              users.persist(row);
            });
    String bearer = tokenService.clientCredentials(CALLER, CALLER_SECRET).accessToken();
    return new Setup(
        params("authorization", "Bearer " + bearer, "userId", id.toString()),
        List.of(bearer),
        List.of(username));
  }

  /** {@value #AN_ADMIN_SIGNED_IN_TO_THE_CLI}'s bearer, and a username no account holds. */
  private Setup noUserWithTheGivenName() {
    Setup admin = adminBearer();
    return new Setup(
        with(admin.params(), "username", "contract-unknown-user"),
        admin.uniqueTokens(),
        List.of());
  }

  private Setup adminBearer() {
    UUID id = person();
    String bearer = tokenService.cli(id).accessToken();
    return new Setup(
        params("authorization", "Bearer " + bearer, "userId", id.toString()),
        List.of(bearer),
        List.of(id.toString()));
  }

  /** A register token an admin minted and nobody spent, and a username no account holds yet. */
  private Setup anUnspentRegisterToken() {
    String token = registerTokens.mint(CALLER).token();
    String suffix = hex();
    return new Setup(
        params("token", token, "username", "contract-" + suffix),
        List.of(token, suffix),
        List.of());
  }

  /** A register token value this idp never minted (or one already spent: the same answer). */
  private Setup noRegisterTokenWithTheGivenValue() {
    String suffix = hex();
    return new Setup(
        params("token", "contract-unknown-register-token", "username", "contract-" + suffix),
        List.of(suffix),
        List.of());
  }

  /**
   * A person who set a password ({@value #PASSWORD}), so the sign-in page's password path
   * answers: {@code username} and {@code password} are what the form sends.
   */
  private Setup aPersonWithAPassword() {
    UUID id = person();
    accounts.setPassword(id, PASSWORD);
    return new Setup(
        params("username", "contract-" + id, "password", PASSWORD, "userId", id.toString()),
        List.of(),
        List.of(id.toString()));
  }

  /**
   * A browser back from signing in, asking where to go: {@code returnHost} is a host the
   * allow-list admits ({@link #RETURN_HOST}) and {@code returnPath} the page it left. Nothing is
   * seeded; the answer is the allow-list's alone.
   */
  private Setup aBrowserReturningToAPlatformHost() {
    return new Setup(
        params("returnHost", RETURN_HOST, "returnPath", RETURN_PATH), List.of(), List.of());
  }

  /**
   * A signed-in person who also signed in to the CLI and to git: two refresh families, each a code
   * exchanged, and {@code sessionToken} the browser's session for the account page that lists and
   * revokes them. {@code familyId} is the git client's, the newer; {@code otherFamilyId} the
   * CLI's, backdated a minute so the newest-first listing never falls back to the random ids.
   */
  private Setup aPersonSignedInToTheCliAndToGit() {
    UUID id = person();
    UUID older = signedIn(publicClients.cli(), id);
    UUID newer = signedIn(publicClients.workstation(), id);
    Instant backdated = Instant.now().minus(Duration.ofMinutes(1));
    QuarkusTransaction.requiringNew()
        .run(
            () ->
                refreshTokenRows
                    .list("familyId", older)
                    .forEach(row -> row.createdAt = backdated));
    Sessions.Opened opened =
        sessions.open(new Users.Account(id, "contract-" + id, List.of("qits:admin")));
    return new Setup(
        params(
            "sessionToken",
            opened.token(),
            "familyId",
            newer.toString(),
            "otherFamilyId",
            older.toString(),
            "userId",
            id.toString()),
        List.of(opened.token()),
        List.of(older.toString(), newer.toString()));
  }

  /** A code issued to {@code client} for the person and exchanged: the refresh family it began. */
  private UUID signedIn(PublicClient client, UUID person) {
    String code = workstations.authorize(client, person, REDIRECT_URI, CODE_CHALLENGE).value();
    String refreshToken =
        workstations.exchangeCode(client, code, REDIRECT_URI, CODE_VERIFIER).refreshToken();
    String hash = ClientSecret.hash(refreshToken);
    IdpWorkstationRefreshToken row =
        QuarkusTransaction.requiringNew()
            .call(() -> refreshTokenRows.find("tokenHash", hash).firstResult());
    return row.familyId;
  }

  private Setup aCommissionedToken() {
    CommissionedTokens.Commissioned issued =
        commissionedTokens.commission(CALLER, CONTEXT_KIND, CONTEXT_ID, null, null);
    String tokenId = issued.token().id().toString();
    return new Setup(
        with(with(caller(), "tokenId", tokenId), "token", issued.value()),
        // The value's random part only, so the recorded value keeps its qits_tok_ prefix.
        List.of(
            issued.value().substring(TOKEN_PREFIX.length()),
            randomSuffix(issued.token().subject())),
        List.of(tokenId));
  }

  /**
   * A token this caller commissioned and then deleted — through {@link CommissionedTokens#delete},
   * the same path {@code DELETE /idp/api/tokens/{tokenId}} runs. {@code token} is the value the
   * context once held; the row behind it is gone, so introspecting it answers the same 404 as a
   * value nothing ever commissioned. Nothing is {@linkplain Setup#created left for a listing} —
   * there is nothing left to list.
   */
  private Setup aCommissionedTokenThatWasDeleted() {
    CommissionedTokens.Commissioned issued =
        commissionedTokens.commission(CALLER, CONTEXT_KIND, CONTEXT_ID, null, null);
    commissionedTokens.delete(issued.token().id(), CALLER);
    String tokenId = issued.token().id().toString();
    return new Setup(
        with(with(caller(), "tokenId", tokenId), "token", issued.value()),
        // The value's random part only, so the recorded value keeps its qits_tok_ prefix.
        List.of(issued.value().substring(TOKEN_PREFIX.length())),
        List.of());
  }

  /** A person with {@code qits:admin} and a live session, as a sign-in would leave them. */
  private Setup aSignedInPerson() {
    UUID id = person();
    Sessions.Opened opened =
        sessions.open(new Users.Account(id, "contract-" + id, List.of("qits:admin")));
    return new Setup(
        with(with(caller(), "sessionToken", opened.token()), "userId", id.toString()),
        List.of(opened.token()),
        List.of(id.toString()));
  }

  /**
   * A person who logged in asking to be remembered (qits-1944): {@code sessionToken} is the session
   * that login opened through the device, {@code deviceSecret} the device's current {@code
   * qits-device} value, {@code deviceId} the device, and {@code authorization} the same person's
   * CLI bearer, the other caller the remembered-devices doors accept ({@code qits remembered-devices}).
   */
  private Setup aRememberedDevice() {
    UUID id = person();
    Devices.Remembered remembered =
        devices.remember(
            new Users.Account(id, "contract-" + id, List.of("qits:admin")), "contract-browser/1.0");
    String session = remembered.session().token();
    String bearer = tokenService.cli(id).accessToken();
    return new Setup(
        params(
            "authorization",
            "Bearer " + bearer,
            "sessionToken",
            session,
            "deviceSecret",
            remembered.secret(),
            "deviceId",
            remembered.deviceId().toString(),
            "userId",
            id.toString()),
        List.of(session, remembered.secret(), bearer),
        List.of(remembered.deviceId().toString()));
  }

  /**
   * A signed-in person holding two passkeys (qits-1953), so the account page may list both and
   * remove {@code credentialId} — the newer one — without tripping the last-way-in guard. {@code
   * otherCredentialId} is the older, listed first.
   *
   * <p>Inserted directly with fixed key bytes rather than through a ceremony: the doors under
   * record never verify a signature, and the key never leaves the service anyway. Each credential
   * id is a fresh UUID — a valid base64url string — so the freezer numbers it as an id, sticky to
   * the committed index. The older one is backdated a minute, so the listing's order never falls
   * back to the random ids.
   */
  private Setup aRegisteredPasskey() {
    UUID id = person();
    String older = UUID.randomUUID().toString();
    String newer = UUID.randomUUID().toString();
    for (String credentialId : List.of(older, newer)) {
      accounts.addCredential(
          id,
          new Users.NewAuthenticator(
              credentialId, new UUID(0, 0), new byte[] {1, 2, 3, 4}, -7, 0));
    }
    Instant backdated = Instant.now().minus(Duration.ofMinutes(1));
    QuarkusTransaction.requiringNew()
        .run(() -> credentialRows.findById(older).createdAt = backdated);
    Sessions.Opened opened =
        sessions.open(new Users.Account(id, "contract-" + id, List.of("qits:admin")));
    return new Setup(
        params(
            "sessionToken",
            opened.token(),
            "credentialId",
            newer,
            "otherCredentialId",
            older,
            "userId",
            id.toString()),
        List.of(opened.token()),
        List.of(older, newer));
  }

  private Setup aDatabaseServiceClient() {
    String token = hex();
    String clientId = "contract-" + token;
    serviceClients.create(clientId, CALLER);
    return new Setup(with(caller(), "clientId", clientId), List.of(token), List.of(clientId));
  }

  /**
   * {@value #A_DATABASE_SERVICE_CLIENT_READ_BY_AN_ADMIN_SIGNED_IN_TO_THE_CLI}: one service client,
   * and an admin's CLI bearer as {@code authorization} — what {@code qits service-clients list}
   * sends.
   */
  private Setup aDatabaseServiceClientReadByAnAdminSignedInToTheCli() {
    String token = hex();
    String clientId = "contract-" + token;
    serviceClients.create(clientId, CALLER);
    Setup admin = adminBearer();
    List<String> unique = new ArrayList<>(admin.uniqueTokens());
    unique.add(token);
    List<String> created = new ArrayList<>(admin.created());
    created.add(clientId);
    return new Setup(with(admin.params(), "clientId", clientId), unique, created);
  }

  private Setup noServiceClientWithTheGivenId() {
    String token = hex();
    return new Setup(
        with(caller(), "clientId", "contract-" + token), List.of(token), List.of("contract-" + token));
  }

  /**
   * The service-client store holding exactly the clients the suite adopts at start, plus two past
   * their grace: {@code claimedClientId}, which the request claims, and {@code unclaimedClientId},
   * which nothing claims. Every other service client — what earlier tests and states left — is
   * deleted first, so the collection's whole answer (both lists and the counts) is the same on
   * every run, whatever ran before it.
   */
  private Setup aServiceClientNothingClaims() {
    for (ServiceClients.StoredServiceClient client : serviceClients.list()) {
      if (!ADOPTED.contains(client.clientId())) {
        serviceClients.delete(client.clientId());
      }
    }
    String token = hex();
    String claimed = "contract-claimed-" + token;
    String unclaimed = "contract-unclaimed-" + token;
    serviceClients.create(claimed, CALLER);
    serviceClients.create(unclaimed, CALLER);
    Instant old = Instant.now().minus(UnclaimedServiceClientCollector.GRACE).minusSeconds(3600);
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              serviceClientRows.findById(claimed).createdAt = old;
              serviceClientRows.findById(unclaimed).createdAt = old;
            });
    ServiceClientsAccess.reload(serviceClients);
    return new Setup(
        with(with(caller(), "claimedClientId", claimed), "unclaimedClientId", unclaimed),
        List.of(token),
        List.of());
  }

  /**
   * {@value #A_SERVICE_CLIENT_NOTHING_CLAIMS}, the caller presenting its own bearer instead of its
   * Basic pair: {@code authorization} is {@code Bearer <token>}, a token this idp minted for
   * {@value #CALLER} by client credentials — a service client holding {@code qits:system}, which is
   * what the collection door takes a bearer from (the orchestrator calls it so). The store is set up
   * exactly as for the Basic caller, so the answer is the same.
   */
  private Setup aServiceClientNothingClaimsCallingWithItsBearer() {
    Setup claims = aServiceClientNothingClaims();
    String bearer = tokenService.clientCredentials(CALLER, CALLER_SECRET).accessToken();
    List<String> unique = new ArrayList<>(claims.uniqueTokens());
    unique.add(bearer);
    return new Setup(
        with(claims.params(), "authorization", "Bearer " + bearer),
        List.copyOf(unique),
        claims.created());
  }

  /**
   * A commissioned {@code dyn-} client about to hand itself back: the caller is the client ITSELF,
   * {@code authorization} the Basic of its own {@code clientId} and {@code clientSecret} — any
   * credential may decommission its own row with no platform role (the bootstrap hands back its
   * publishing credential so). The pair is fixed, {@link #HANDBACK_CLIENT_ID} and {@link
   * #HANDBACK_SECRET}, rather than random: a random pair's Basic header could not be frozen, and
   * the row is seeded afresh (any earlier one of that id evicted first) on every run.
   */
  private Setup aCommissionedClientHandingItselfBack() {
    return handingItselfBack(HANDBACK_CLIENT_ID, HANDBACK_SECRET);
  }

  private Setup handingItselfBack(String clientId, String clientSecret) {
    seedCommissionedClient(clientId, clientSecret);
    String own =
        "Basic "
            + Base64.getEncoder()
                .encodeToString(
                    (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
    Map<String, String> params =
        params(
            "authorization", own,
            "clientId", clientId,
            "clientSecret", clientSecret,
            "secret", clientSecret);
    return new Setup(params, List.of(), List.of(clientId));
  }

  /**
   * A code the person approved for the CLI ({@code qits-cli}) or the git client ({@code
   * qits-git-workstation}), bound to {@code redirectUri} — the loopback {@link #REDIRECT_URI}, or
   * for {@code qits login} the connect page {@link #CLI_PAGE_URI} — and to {@link
   * #CODE_VERIFIER}'s challenge: what {@code GET /idp/authorize} leaves in the store, without a
   * browser. The exchange must name the same {@code redirect_uri}, so it is the state's param.
   */
  private Setup anAuthorizationCode(boolean cli, String redirectUri) {
    PublicClient client = cli ? publicClients.cli() : publicClients.workstation();
    String code = workstations.authorize(client, person(), redirectUri, CODE_CHALLENGE).value();
    return new Setup(
        params(
            "clientId", client.id(),
            "code", code,
            "codeVerifier", CODE_VERIFIER,
            "redirectUri", redirectUri),
        List.of(code),
        List.of());
  }

  /** A signed-in CLI or git client: a code already exchanged, its refresh token live. */
  private Setup aSessionToRefresh(boolean cli) {
    PublicClient client = cli ? publicClients.cli() : publicClients.workstation();
    String code =
        workstations.authorize(client, person(), REDIRECT_URI, CODE_CHALLENGE).value();
    String refreshToken =
        workstations.exchangeCode(client, code, REDIRECT_URI, CODE_VERIFIER).refreshToken();
    Map<String, String> params = params("clientId", client.id(), "refreshToken", refreshToken);
    if (!cli) {
      params = with(params, "audience", AUDIENCE);
    }
    return new Setup(params, List.of(refreshToken), List.of());
  }

  // --- the token exchange -----------------------------------------------------------------------

  /**
   * {@value #A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_A_PERSONS_TOKEN}: {@code authorization} is the
   * actor's Basic ({@link #EXCHANGE_ACTOR}), {@code subjectToken} a fresh person's CLI bearer — a
   * JWT this idp issued, whose fifteen minutes outlast the exchange's five, so the answer's {@code
   * expires_in} is the exchange's own and stable.
   */
  private Setup anActorExchangingAPersonsToken() {
    String subject = personsToken();
    return new Setup(
        exchangeParams(exchangeActor(), EXCHANGE_ACTOR, subject), List.of(subject), List.of());
  }

  /**
   * {@value #A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_A_COMMISSIONED_TOKEN}: the actor, and {@code
   * subjectToken} a live commissioned {@code qits_tok_} value, as the edge holds one. It has no
   * expiry, so the exchanged token lives the exchange's five minutes.
   */
  private Setup anActorExchangingACommissionedToken() {
    CommissionedTokens.Commissioned issued =
        commissionedTokens.commission(CALLER, CONTEXT_KIND, CONTEXT_ID, null, null);
    return new Setup(
        exchangeParams(exchangeActor(), EXCHANGE_ACTOR, issued.value()),
        // The value's random part only, so the recorded value keeps its qits_tok_ prefix.
        List.of(issued.value().substring(TOKEN_PREFIX.length())),
        List.of());
  }

  /**
   * {@value #A_CLIENT_THAT_IS_NO_TOKEN_EXCHANGE_ACTOR}: {@value #CALLER}, a service client that
   * authenticates but is not on {@code qits.idp.token-exchange.actors}, asking to exchange a
   * person's live token. The answer is {@code 400 unauthorized_client}, whatever the subject.
   */
  private Setup aClientThatIsNoTokenExchangeActor() {
    String subject = personsToken();
    return new Setup(
        exchangeParams(callerAuthorization(), CALLER, subject), List.of(subject), List.of());
  }

  /**
   * {@value #A_TOKEN_EXCHANGE_ACTOR_EXCHANGING_AN_EXCHANGED_TOKEN}: the actor, and {@code
   * subjectToken} a token it already exchanged — it carries {@code act}, so exchanging it again is
   * a chain, and the answer is {@code 400 invalid_grant}.
   */
  private Setup anActorExchangingAnExchangedToken() {
    String authorization = exchangeActor();
    String subject =
        tokenService.exchanged(claimsOf(personsToken()), EXCHANGE_ACTOR).accessToken();
    return new Setup(
        exchangeParams(authorization, EXCHANGE_ACTOR, subject), List.of(subject), List.of());
  }

  /**
   * A fresh person's CLI bearer, signed by {@link ContractSigningKey}. The JWT is frozen whole, and
   * its length — which the frozen value keeps — follows the {@code kid} header: signed by whichever
   * key the run happened to start with, it would record one length when this state runs before
   * {@value #A_PUBLISHED_SIGNING_KEY} and another after it.
   */
  private String personsToken() {
    aPublishedSigningKey();
    return tokenService.cli(person()).accessToken();
  }

  /**
   * {@link #EXCHANGE_ACTOR} as a service client holding {@link #EXCHANGE_ACTOR_SECRET} — any
   * earlier row of that id, with whatever secret, replaced — and its Basic header.
   */
  private String exchangeActor() {
    serviceClients.delete(EXCHANGE_ACTOR);
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              IdpServiceClient row = new IdpServiceClient();
              row.clientId = EXCHANGE_ACTOR;
              row.secretHash = ClientSecret.hash(EXCHANGE_ACTOR_SECRET);
              row.createdBy = CALLER;
              row.createdAt = Instant.now();
              serviceClientRows.persist(row);
            });
    ServiceClientsAccess.reload(serviceClients);
    return "Basic "
        + Base64.getEncoder()
            .encodeToString(
                (EXCHANGE_ACTOR + ":" + EXCHANGE_ACTOR_SECRET).getBytes(StandardCharsets.UTF_8));
  }

  /** The exchange's params: who authenticates ({@code callerClientId}) and the subject. */
  private static Map<String, String> exchangeParams(
      String authorization, String callerClientId, String subjectToken) {
    return params(
        "authorization", authorization,
        "callerClientId", callerClientId,
        "subjectToken", subjectToken);
  }

  /** A JWT's claims, unverified: it was minted here a line earlier. */
  private static Map<String, Object> claimsOf(String jwt) {
    try {
      JwtClaims claims =
          new JwtConsumerBuilder()
              .setSkipSignatureVerification()
              .setSkipAllValidators()
              .build()
              .processToClaims(jwt);
      return claims.getClaimsMap();
    } catch (InvalidJwtException e) {
      throw new IllegalStateException("a token minted here does not parse", e);
    }
  }

  /**
   * A commissioner about to commission: the caller, and the context values its body names — the
   * ids it varies per call, the project it scopes to, the branch it states. Nothing is seeded: the
   * commission the consumer sends is what makes the row, and a row's id is fresh every time. A
   * {@code {param}} the recording's body names is filled from these, and a consumer names each
   * with a provider-state generator.
   */
  private Setup commissioning(String... keysAndValues) {
    Map<String, String> params = caller();
    for (int i = 0; i < keysAndValues.length; i += 2) {
      params = with(params, keysAndValues[i], keysAndValues[i + 1]);
    }
    return new Setup(params, List.of(), List.of());
  }

  /**
   * {@value #A_PROJECT_AGENTS_TOKEN_BEING_COMMISSIONED} (qits-2518): {@code project-agent}'s
   * subject is fixed by its context, {@value #PROJECT_AGENT_SUBJECT}, so unlike every other
   * commissioner here this one is not "a fresh row every time" — {@link #CALLER} commissioning it
   * again rotates the same row in place, which is idempotent on its own. The one case that is not
   * is a row a different owner holds: that 409s the door, so it is cleared here first rather than
   * left for the next run to trip over.
   */
  private Setup aProjectAgentsTokenBeingCommissioned() {
    clearIfHeldByAnotherOwner(PROJECT_AGENT_SUBJECT);
    return commissioning("contextId", PROJECT_AGENT_CONTEXT_ID, "projectId", uuid());
  }

  /**
   * Deletes {@code subject}'s row when it belongs to someone other than {@link #CALLER} — the
   * guard {@link #aProjectAgentsTokenBeingCommissioned} needs so a fixed-subject state is
   * idempotent across runs: {@link #CALLER} itself never needs clearing, because recommissioning
   * under the same owner rotates the row rather than refusing it.
   */
  private void clearIfHeldByAnotherOwner(String subject) {
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              IdpToken row = tokenRows.find("subject", subject).firstResult();
              if (row != null && !row.owner.equals(CALLER)) {
                tokenRows.delete(row);
              }
            });
  }

  private static String uuid() {
    return UUID.randomUUID().toString();
  }

  /** A fresh person holding {@code qits:admin}; their id. */
  private UUID person() {
    UUID id = UUID.randomUUID();
    QuarkusTransaction.requiringNew()
        .run(
            () -> {
              IdpUser row = new IdpUser();
              row.id = id;
              row.username = "contract-" + id;
              row.createdAt = Instant.now();
              users.persist(row);
              IdpUserRole role = new IdpUserRole();
              role.userId = id;
              role.role = "qits:admin";
              role.createdAt = Instant.now();
              role.persist();
            });
    return id;
  }

  // --- helpers ---------------------------------------------------------------------------------

  private static Map<String, String> caller() {
    return params("authorization", callerAuthorization(), "callerClientId", CALLER);
  }

  /**
   * The random tail of a generated name: 16 random bytes, base64url without padding, so 22
   * characters. Counted from the end, not split on {@code -}, which base64url may contain.
   */
  private static String randomSuffix(String name) {
    return name.substring(name.length() - 22);
  }

  private static String s256(String verifier) {
    try {
      return Base64.getUrlEncoder()
          .withoutPadding()
          .encodeToString(
              MessageDigest.getInstance("SHA-256")
                  .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
    } catch (NoSuchAlgorithmException impossible) {
      throw new IllegalStateException(impossible);
    }
  }

  private static String hex() {
    byte[] bytes = new byte[4];
    ThreadLocalRandom.current().nextBytes(bytes);
    return HexFormat.of().formatHex(bytes);
  }

  private static Map<String, String> with(Map<String, String> params, String key, String value) {
    Map<String, String> out = new TreeMap<>(params);
    out.put(key, value);
    return Collections.unmodifiableMap(out);
  }

  private static Map<String, String> params(String... keysAndValues) {
    Map<String, String> out = new TreeMap<>();
    for (int i = 0; i < keysAndValues.length; i += 2) {
      out.put(keysAndValues[i], keysAndValues[i + 1]);
    }
    return Collections.unmodifiableMap(out);
  }
}
