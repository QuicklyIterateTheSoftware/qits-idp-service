package eu.wohlben.qits.idp.api;

import eu.wohlben.qits.idp.control.Devices;
import eu.wohlben.qits.idp.control.RandomSecret;
import eu.wohlben.qits.idp.control.RegisterTokens;
import eu.wohlben.qits.idp.control.Registrations;
import eu.wohlben.qits.idp.control.Sessions;
import eu.wohlben.qits.idp.control.Users;
import eu.wohlben.qits.idp.error.AuthException;
import io.quarkus.security.webauthn.WebAuthnCredentialRecord;
import io.quarkus.security.webauthn.WebAuthnCredentialRecord.RequiredPersistedData;
import io.quarkus.security.webauthn.WebAuthnSecurity;
import io.smallrye.common.annotation.Blocking;
import io.smallrye.mutiny.Uni;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.CookieParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.Map;
import java.util.List;
import java.util.Optional;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.openapi.annotations.Operation;
import org.jboss.logging.Logger;
import org.jboss.resteasy.reactive.RestResponse;

/**
 * The user surface: {@code /idp/api/auth} — register, log in, resume, log out, set a password.
 *
 * <h2>What this class is, and what the extension is</h2>
 *
 * <p>quarkus-security-webauthn is used here as a <b>library</b>. {@link WebAuthnSecurity} makes the
 * challenges and verifies the attestation and the assertion; everything a login <i>means</i> —
 * which account it is, whether a register token was spent, what session comes out — is this
 * service's. The extension's own built-in endpoints are off and its own {@code quarkus-credential}
 * cookie is never written, because {@code rememberUser()} is never called. What the browser gets is
 * {@link SessionCookie}, opaque, introspected at the edge.
 *
 * <h2>Remember me is this service's too</h2>
 *
 * <p>Not the extension's {@code rememberUser()}: a login that sends {@code remember: true} gets a
 * second cookie, {@link DeviceCookie}, scoped to this path, and {@code POST /resume} spends it for a
 * fresh session once the old one has died (qits-1944). The device secret rotates on every resume
 * and a replayed one revokes the device; the whole of that is {@link Devices}. Logout forgets the
 * device behind the session it ends.
 *
 * <h2>The two ways in, and the guard on each</h2>
 *
 * <p><b>Register is guarded by a register token or by an existing session</b>, never by nothing.
 * With a token it is a first registration: a new account, its factor, the token spent, the two
 * bootstrap roles, and a session — one transaction, in {@link Registrations}. Its factor is the
 * passkey the ceremony made or, with none, a password <b>the idp generates</b> and answers once
 * (qits-1260); a registrant never chooses one. With a session it is
 * the same ceremony used to add a <i>second</i> authenticator to the account already signed in, so
 * there is no new account, no token to spend and no new cookie.
 *
 * <p><b>Login is anonymous, and its failures are uniform.</b> Every way it can fail — an unknown
 * name, an account with no password, a wrong password, an assertion that did not verify — is one
 * 401 with one code. The one thing that does leak is inherent to WebAuthn: login options are
 * answered for any name, which is why they say nothing about whether that name has credentials.
 *
 * <h2>The order of the ceremony, and why options check the token first</h2>
 *
 * <p>{@code register-options} verifies the register token <b>before</b> it creates any ceremony
 * state. A browser that cannot register must not be handed a challenge and a cookie and refused
 * afterwards, and an authenticator must not be asked to make a key that will be thrown away. The
 * token is checked again inside the registration's transaction, because between the two calls it
 * may have been spent.
 *
 * <p>All of this sits under {@code /api}, which {@code quarkus.quinoa.ignored-path-prefixes}
 * already covers — so the client's SPA fallback is untouched by these routes and the ignore list
 * did not have to change for them.
 */
@Path("/api/auth")
@Produces(MediaType.APPLICATION_JSON)
@Blocking
public class IdpAuthController {

  @Inject BrowserSession browserSession;

  private static final Logger LOG = Logger.getLogger(IdpAuthController.class);

  /**
   * What a register or register-options call sends.
   *
   * <p>One record for both calls on purpose: options reads {@code username} and {@code token},
   * register reads all four, and a second near-identical type would be a second thing to keep in
   * step — and a second thing for a native image to register for reflection.
   *
   * @param username the requested login name. Ignored when a session is guarding the call: an
   *     authenticator is added to the account that is signed in, never to a name it asks for.
   * @param token the one-time register token. Absent on the session-guarded path.
   * @param password <b>refused when non-empty</b> (qits-1260): the idp sets the password on
   *     registration and answers it once. The member stays so that a client still sending one is
   *     told so (400) rather than having it silently dropped.
   * @param attestation the browser's {@code PublicKeyCredential}, verbatim — the object
   *     {@code navigator.credentials.create()} resolved to, serialized with its {@code ArrayBuffer}
   *     members base64url-encoded. Passed through to the extension untouched.
   */
  public record RegisterRequest(
      String username, String token, String password, Map<String, Object> attestation) {}

  /**
   * What a login or login-options call sends.
   *
   * @param username the login name. Optional on both: the assertion names the credential, and the
   *     credential names the account. When present on {@code login} it must agree with it.
   * @param password the password, for the fallback path.
   * @param assertion the browser's {@code PublicKeyCredential} from
   *     {@code navigator.credentials.get()}, verbatim.
   * @param remember true to remember this browser ({@link Devices}, qits-1944): the answer then sets
   *     {@link DeviceCookie} beside the session cookie. Null, absent and false all mean no.
   */
  public record LoginRequest(
      String username, String password, Map<String, Object> assertion, Boolean remember) {

    /** The shape before {@code remember} existed: a login that does not ask to be remembered. */
    public LoginRequest(String username, String password, Map<String, Object> assertion) {
      this(username, password, assertion, null);
    }
  }

  /** What {@code /password} sends. */
  public record PasswordRequest(String password) {}

  @Inject WebAuthnSecurity webAuthn;

  /**
   * The WebAuthn extension's challenge cookie (twelfth review). The extension reads it with Vert.x
   * {@code getCookie}, which takes the first value; a sibling host could plant one with a longer
   * {@code Path}, which browsers send first, and the ceremony would restore the planter's challenge.
   * So every ceremony first counts the name strictly: more than one is 400, visibly.
   */
  @ConfigProperty(
      name = "quarkus.webauthn.challenge-cookie-name",
      defaultValue = "_quarkus_webauthn_challenge")
  String challengeCookie;

  private void oneChallenge(RoutingContext ctx) {
    if (StrictCookie.count(ctx.request().headers().getAll(HttpHeaders.COOKIE), challengeCookie) > 1) {
      throw AuthException.invalidRequest(
          "more than one passkey challenge cookie arrived; reload the page and try again");
    }
  }

  @Inject Users users;

  @Inject RegisterTokens tokens;

  @Inject Registrations registrations;

  @Inject Sessions sessions;

  @Inject Devices devices;

  @Inject BrowserSso browserSso;

  /** The one server-validated answer the SPA may use for its post-login document navigation. */
  public record ReturnLocation(String location) {}

  /**
   * Resolve an edge-supplied browser return target.
   *
   * <p>This stays server-side rather than having the SPA compare a suffix: a public page can be
   * linked with arbitrary query parameters, while this process owns the configured allow-list.
   */
  @GET
  @Path("/return-location")
  @Operation(operationId = "getReturnLocation")
  public RestResponse<ReturnLocation> returnLocation(
      @QueryParam("return_host") String host, @QueryParam("return_path") String path) {
    return RestResponse.ResponseBuilder.ok(new ReturnLocation(browserSso.returnLocation(host, path)))
        .header(HttpHeaders.CACHE_CONTROL, "no-store")
        .header("Pragma", "no-cache")
        .build();
  }

  /**
   * The WebAuthn creation options for a registration.
   *
   * <p>The answer is the extension's own serialization of {@code
   * PublicKeyCredentialCreationOptions} — {@code rp}, {@code user}, {@code challenge}, {@code
   * pubKeyCredParams} and the rest, with every binary member base64url — because that is what
   * {@code navigator.credentials.create()} takes and the client should not have to rebuild it. It
   * comes back beside a {@code _quarkus_webauthn_challenge} cookie, which is the server's only
   * memory of the challenge and must ride the next call.
   */
  @POST
  @Path("/register-options")
  @Consumes(MediaType.APPLICATION_JSON)
  @Operation(operationId = "getRegisterOptions")
  public String registerOptions(
      @Context RoutingContext ctx,
      RegisterRequest request) {
    oneChallenge(ctx);
    String sessionToken = browserSession.token();
    Registrant who = registrant(request, sessionToken);
    // displayName is the username: this idp stores no display name, and a browser prompt showing
    // the login name is the honest thing for an installation with one operator.
    return webAuthn.toJsonString(
        webAuthn.getRegisterChallenge(who.username(), who.username(), ctx).await().indefinitely());
  }

  /**
   * Finish a registration: an attestation, or — on the token path — none, and the idp makes a
   * password.
   *
   * <p>On the token path the answer opens a session and sets the cookie — a fresh operator is
   * signed in by the act of registering, which is the whole point of the bootstrap flow. <b>With no
   * attestation the idp generates the password</b> (qits-1260): {@link RandomSecret#password()},
   * stored only as its hash, answered once as {@code password} and never again. With an attestation
   * the account is passkey-only and the answer has no {@code password}. A body that sends a
   * password of its own is refused (400) on every path.
   *
   * <p>On the session path nothing about the session changes; the answer describes the session that
   * was already there, so a client can render the same thing either way.
   */
  @POST
  @Path("/register")
  @Consumes(MediaType.APPLICATION_JSON)
  @Operation(operationId = "register")
  public RestResponse<RegisteredView> register(
      @Context RoutingContext ctx,
      RegisterRequest request) {
    String sessionToken = browserSession.token();
    if (request != null && request.password() != null && !request.password().isEmpty()) {
      throw AuthException.invalidRequest(
          "the idp sets the password on registration; do not send one");
    }
    Registrant who = registrant(request, sessionToken);

    Users.NewAuthenticator authenticator = null;
    if (request.attestation() != null && !request.attestation().isEmpty()) {
      oneChallenge(ctx);
      WebAuthnCredentialRecord verified =
          verify(
              webAuthn.register(who.username(), new JsonObject(request.attestation()), ctx),
              "the registration ceremony did not verify");
      authenticator = toAuthenticator(verified);
    }

    if (who.session() != null) {
      if (authenticator == null) {
        throw AuthException.invalidRequest(
            "a session-authenticated registration adds an authenticator;"
                + " use /api/auth/password to set a password");
      }
      users.addCredential(who.session().userId(), authenticator);
      LOG.infof("added an authenticator to %s", who.username());
      // No cookie: the session that authorised this call is the session that continues.
      return RestResponse.ResponseBuilder.create(
              Response.Status.OK, RegisteredView.of(SessionView.of(who.session()), null))
          .header(HttpHeaders.CACHE_CONTROL, "no-store")
          .header("Pragma", "no-cache")
          .build();
    }

    // No passkey: the idp makes the password. It goes to the store only as its hash (Users'
    // ordinary path), and to the registrant only in this one answer — never to a log line.
    String password = authenticator == null ? RandomSecret.password() : null;
    Sessions.Opened opened =
        registrations.withToken(who.token(), who.username(), authenticator, password);
    return withSession(
        ctx,
        opened,
        RegisteredView.of(SessionView.of(opened.session()), password));
  }

  /**
   * The WebAuthn request options for a login — the extension's serialization of {@code
   * PublicKeyCredentialRequestOptions}, and a challenge cookie beside it.
   *
   * <p><b>Anonymous, and it answers for any name.</b> The list of allowed credentials is empty
   * whatever was asked for (the extension leaves it empty upstream), so this is not a "does this
   * account exist" oracle — and a blank or absent username is fine too, which is the discoverable
   * -credential flow where the authenticator itself picks the account.
   */
  @POST
  @Path("/login-options")
  @Consumes(MediaType.APPLICATION_JSON)
  @Operation(operationId = "getLoginOptions")
  public String loginOptions(@Context RoutingContext ctx, LoginRequest request) {
    oneChallenge(ctx);
    String username = request == null || request.username() == null ? "" : request.username().trim();
    return webAuthn.toJsonString(
        webAuthn.getLoginChallenge(username, ctx).await().indefinitely());
  }

  /**
   * Log in with an assertion or with a password. Success sets the cookie; failure is one 401.
   *
   * <p>With {@code remember: true} the login also remembers this browser: one {@link Devices}
   * transaction makes the device and opens the session through it, and the answer carries two
   * {@code Set-Cookie} lines, {@link SessionCookie} and {@link DeviceCookie}. The device's label is
   * the request's {@code User-Agent}.
   */
  @POST
  @Path("/login")
  @Consumes(MediaType.APPLICATION_JSON)
  @Operation(operationId = "login")
  public RestResponse<SessionView> login(@Context RoutingContext ctx, LoginRequest request) {
    if (request == null) {
      throw AuthException.invalidRequest("a JSON body is required");
    }
    Users.Account account =
        request.assertion() != null && !request.assertion().isEmpty()
            ? byAssertion(ctx, request)
            : byPassword(request);
    if (Boolean.TRUE.equals(request.remember())) {
      Devices.Remembered remembered =
          devices.remember(account, ctx.request().getHeader(HttpHeaders.USER_AGENT));
      LOG.infof("%s asked to be remembered on a new device", account.username());
      return withSession(
          ctx,
          remembered.session(),
          SessionView.of(remembered.session().session()),
          DeviceCookie.set(
              remembered.secret(),
              Devices.remaining(remembered.absoluteExpiresAt()),
              SessionCookie.isSecure(ctx),
              browserSso.local()));
    }
    return issued(ctx, sessions.open(account));
  }

  /**
   * Spend the {@link DeviceCookie} for a fresh session (qits-1944).
   *
   * <p><b>Anonymous, like login</b> — the device secret is the credential, and there is no body and
   * so no {@code @Consumes}. A success is 204 with the new {@link SessionCookie} and, when the
   * secret rotated, the new {@link DeviceCookie}; a resume that presented a just-spent secret
   * within the grace (two tabs at once) gets the session and no device line, so the browser keeps
   * the cookie the other tab was answered. Every refusal — no cookie, an unknown, expired or
   * revoked device, a replay — is the login's one 401, and it clears the device cookie, because a
   * browser holding one that will never resume should stop presenting it. Which refusal it was is
   * {@link Devices}' log line, never the answer.
   */
  @POST
  @Path("/resume")
  @Operation(operationId = "resume")
  public Response resume(@Context RoutingContext ctx) {
    boolean secure = SessionCookie.isSecure(ctx);
    boolean local = browserSso.local();
    List<String> cookies = ctx.request().headers().getAll(HttpHeaders.COOKIE);
    // Strictly (qits-3523): two device cookies, in any spelling, are no device. Never through
    // @CookieParam, which kept the last value, so a planted one won.
    String deviceSecret = DeviceCookie.read(cookies, local);
    Optional<Devices.Resumed> resumed =
        deviceSecret == null ? Optional.empty() : devices.resume(deviceSecret);
    if (resumed.isEmpty()) {
      // The login's own refusal, byte for byte, plus the clearing line. Thrown, it would lose the
      // header; built through the mapper, it cannot drift from the shape every 401 here has.
      Response.ResponseBuilder refused =
          Response.fromResponse(
              new AuthExceptionMapper()
                  .toResponse(
                      AuthException.invalidCredentials(
                          "the remembered device is unknown, expired or revoked")));
      // With two values the browser's own device cookie may be one of them: a clearing line
      // names no value, so it would delete that one too. Nothing is cleared then.
      if (!DeviceCookie.duplicated(cookies, local)) {
        refused.header(HttpHeaders.SET_COOKIE, DeviceCookie.clear(secure, local));
      }
      return refused.build();
    }
    Devices.Resumed answer = resumed.get();
    Response.ResponseBuilder ok =
        Response.noContent()
            .header(
                HttpHeaders.SET_COOKIE,
                SessionCookie.set(
                    answer.session().token(), sessions.ttl(), secure, browserSso.cookieDomain()));
    if (answer.secret() != null) {
      ok.header(
          HttpHeaders.SET_COOKIE,
          DeviceCookie.set(
              answer.secret(), Devices.remaining(answer.absoluteExpiresAt()), secure, local));
    }
    return ok.header(HttpHeaders.CACHE_CONTROL, "no-store").header("Pragma", "no-cache").build();
  }

  /**
   * End the session and clear the cookie.
   *
   * <p>A live session is required. This endpoint mutates session state and is not part of the
   * anonymous login/register bootstrap surface. There is no {@code @Consumes}: this call has no
   * body, and a POST with no {@code Content-Type} would not match a JSON one.
   *
   * <p><b>Logging out forgets the browser too</b> (qits-1944): the device the session was opened
   * through, and the one the {@link DeviceCookie} names when the browser sent it, are revoked with
   * every session they opened, and the device cookie is cleared beside the session cookie. Only the
   * signed-in account's own devices; a cookie naming somebody else's is ignored.
   */
  @POST
  @Path("/logout")
  @Operation(operationId = "logout")
  public Response logout(@Context RoutingContext ctx) {
    String deviceSecret =
        DeviceCookie.read(ctx.request().headers().getAll(HttpHeaders.COOKIE), browserSso.local());
    String sessionToken = browserSession.token();
    Sessions.Live session = requireSession(sessionToken);
    sessions.revoke(sessionToken);
    boolean forgot = devices.revoke(session.userId(), session.deviceId());
    forgot |= devices.revokeBySecret(session.userId(), deviceSecret);
    LOG.info(
        forgot
            ? "a session was ended by its holder, and its device forgotten"
            : "a session was ended by its holder");
    boolean secure = SessionCookie.isSecure(ctx);
    return Response.noContent()
        .header(HttpHeaders.SET_COOKIE, SessionCookie.clear(secure, browserSso.cookieDomain()))
        .header(HttpHeaders.SET_COOKIE, DeviceCookie.clear(secure, browserSso.local()))
        .build();
  }

  /**
   * Set or replace the signed-in account's password.
   *
   * <p>Session-guarded, because a password is set by someone who is already authenticated — this is
   * the second factor being added, not a reset flow. There is no reset flow: an installation with
   * one operator and a lost password re-registers from a new token.
   *
   * <p><b>Non-empty is the whole rule</b>, deliberately: no length floor, no character classes, no
   * expiry. The reasoning is on {@code PasswordHash}.
   */
  @POST
  @Path("/password")
  @Consumes(MediaType.APPLICATION_JSON)
  @Operation(operationId = "setPassword")
  public Response password(PasswordRequest request) {
    String sessionToken = browserSession.token();
    Sessions.Live session = requireSession(sessionToken);
    users.setPassword(
        session.userId(), Users.requirePassword(request == null ? null : request.password()));
    LOG.infof("the password of %s was set", session.username());
    return Response.noContent().build();
  }

  // --- the guards -----------------------------------------------------------------------------

  /** Who a register call may act as, and by which of the two guards. Exactly one is set. */
  private record Registrant(String username, Sessions.Live session, String token) {}

  /**
   * The register guard: an unspent register token, or a live session.
   *
   * <p>The token is tried first because it is the explicit intent — a browser that still holds a
   * stale session cookie and is registering a new account from a fresh token means the token.
   *
   * <p>On the token path the name is checked for being free <b>here</b> rather than only inside the
   * transaction, so that a taken name is answered before the ceremony runs instead of after the
   * user has touched their authenticator. It is checked again there, because this one is advisory:
   * two registrations racing for the same name are separated by the unique index and by nothing in
   * this method.
   */
  private Registrant registrant(RegisterRequest request, String sessionToken) {
    if (request == null) {
      throw AuthException.invalidRequest("a JSON body is required");
    }
    if (request.token() != null && !request.token().isBlank()) {
      tokens.requireUnspent(request.token());
      String username = Users.normaliseUsername(request.username());
      if (users.byUsername(username).isPresent()) {
        throw AuthException.invalidRequest("that username is taken");
      }
      return new Registrant(username, null, request.token());
    }
    Sessions.Live session =
        sessions
            .resolve(sessionToken)
            .orElseThrow(
                () ->
                    AuthException.invalidCredentials(
                        "a register token or a signed-in session is required"));
    return new Registrant(session.username(), session, null);
  }

  /** The session guard, for the routes that only a signed-in user may call. */
  private Sessions.Live requireSession(String sessionToken) {
    return sessions
        .resolve(sessionToken)
        .orElseThrow(() -> AuthException.invalidCredentials("a signed-in session is required"));
  }

  // --- the two login paths --------------------------------------------------------------------

  private Users.Account byAssertion(RoutingContext ctx, LoginRequest request) {
    oneChallenge(ctx);
    WebAuthnCredentialRecord verified =
        verify(
            webAuthn.login(new JsonObject(request.assertion()), ctx),
            "the login ceremony did not verify");
    Users.Account account =
        users
            .byUsername(verified.getUsername())
            .orElseThrow(
                () ->
                    AuthException.invalidCredentials(
                        "the assertion verified against a credential whose account is gone"));
    if (request.username() != null
        && !request.username().isBlank()
        && !request.username().trim().equals(account.username())) {
      // The page asked to sign in as one account and the authenticator answered for another.
      throw AuthException.invalidCredentials("the assertion is for a different account");
    }
    // The counter only ever increases, and webauthn4j refuses a login whose counter went backwards
    // — a cloned authenticator. That check works only while the newest value is stored.
    users.recordCounter(verified.getCredentialID(), verified.getCounter());
    return account;
  }

  private Users.Account byPassword(LoginRequest request) {
    String username = request.username() == null ? null : request.username().trim();
    return users
        .authenticate(username, request.password())
        .orElseThrow(
            () ->
                AuthException.invalidCredentials(
                    "no account with that name and password"));
  }

  // --- the plumbing ---------------------------------------------------------------------------

  /** The answer that opens a session: the view, the cookie, and no caching of either. */
  private RestResponse<SessionView> issued(RoutingContext ctx, Sessions.Opened opened) {
    return withSession(ctx, opened, SessionView.of(opened.session()));
  }

  /**
   * {@link #issued}, for any body: the register answer carries one more field than a login's.
   *
   * @param more further {@code Set-Cookie} lines — a remembering login's {@link DeviceCookie}
   */
  private <T> RestResponse<T> withSession(
      RoutingContext ctx, Sessions.Opened opened, T body, String... more) {
    RestResponse.ResponseBuilder<T> answer =
        RestResponse.ResponseBuilder.create(Response.Status.OK, body)
            .header(
                HttpHeaders.SET_COOKIE,
                SessionCookie.set(
                    opened.token(),
                    sessions.ttl(),
                    SessionCookie.isSecure(ctx),
                    browserSso.cookieDomain()));
    for (String line : more) {
      answer.header(HttpHeaders.SET_COOKIE, line);
    }
    // The body describes a credential and the header IS one. Same rule as the token response.
    return answer.header(HttpHeaders.CACHE_CONTROL, "no-store").header("Pragma", "no-cache").build();
  }

  /**
   * Run a ceremony verification and turn everything it can fail with into one 401.
   *
   * <p>The extension reports a missing challenge cookie, a malformed body and a signature that did
   * not verify as three different exceptions, and a caller is told about none of them: which one it
   * was is in the log line, with its stack. <b>An {@link AuthException} thrown from inside passes
   * through unchanged</b>, so the guards keep their own wording.
   *
   * <p>The honest wart: a database failure reached through the extension's credential lookup lands
   * here too and is answered 401 rather than 500. It is logged with its cause, which is where the
   * difference is visible — and by the time it happens {@code DbRetry} has already spent its
   * patience, so the request was failing either way.
   */
  private static <T> T verify(Uni<T> ceremony, String refusal) {
    try {
      return ceremony.await().indefinitely();
    } catch (AuthException passThrough) {
      throw passThrough;
    } catch (RuntimeException failure) {
      LOG.warnf(failure, "webauthn ceremony refused: %s", refusal);
      throw AuthException.invalidCredentials(refusal);
    }
  }

  /** The verified credential, reduced to the six fields the store keeps. */
  private static Users.NewAuthenticator toAuthenticator(WebAuthnCredentialRecord verified) {
    RequiredPersistedData data = verified.getRequiredPersistedData();
    return new Users.NewAuthenticator(
        data.credentialId(),
        data.aaguid(),
        data.publicKey(),
        data.publicKeyAlgorithm(),
        data.counter());
  }
}
