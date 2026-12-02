package eu.wohlben.qits.idp.api;

import eu.wohlben.qits.idp.control.CommissionedTokens;
import eu.wohlben.qits.idp.control.Issuer;
import eu.wohlben.qits.idp.control.SigningKeys;
import eu.wohlben.qits.idp.control.SigningKeys.SigningKey;
import eu.wohlben.qits.idp.control.TokenService;
import eu.wohlben.qits.idp.control.TokenValue;
import eu.wohlben.qits.idp.error.OAuthException;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.security.Key;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jwa.AlgorithmConstraints.ConstraintType;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.MalformedClaimException;
import org.jose4j.jwt.consumer.InvalidJwtException;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import org.jose4j.jwx.JsonWebStructure;
import org.jose4j.keys.resolvers.VerificationKeyResolver;

/**
 * "Who is calling", for a <b>read</b> route that accepts a bearer beside {@link BasicCaller}'s pair:
 * a JWT this idp itself issued, verified in-process, or a live commissioned {@code qits_tok_} token.
 *
 * <p><b>A commissioned token arrives here raw</b> (qits-2725). Every other service sees an agent's
 * or the desk's {@code QITS_TOKEN} as the short JWT the edge's introspection mints for it, but under
 * idp's own route the edge passes {@code Authorization} through untouched, so the opaque value is
 * what reaches this class. It is resolved the way {@code POST /idp/api/tokens/introspect} resolves
 * it ({@link CommissionedTokens#introspect}) into the claims that introspection JWT would carry
 * ({@link TokenService#commissionedSubject}): the same {@code sub} and {@code groups} a door behind
 * the edge would see, so every role check below answers exactly as it would there. Before this, a
 * live token was refused as {@code invalid_token} (401) on every bearer door — an agent was told it
 * had not authenticated where the design says 403, and the desk was refused reads it is admitted to.
 * A deleted token, or one whose owner is gone, is still 401.
 *
 * <p><b>In-process, against {@link SigningKeys#published()}</b> — the exact key list {@code GET
 * /idp/jwks} serves, resolved by the token's {@code kid} — with no OIDC stack and no HTTP call to
 * itself. That is what keeps clear of the circular boot dependency {@code IdpClientsController}
 * warns about: the keys are already loaded at boot, and verifying against them is a lookup.
 *
 * <p>The checks are the ones every consumer makes ({@code PublishedJwks} in the suite is the same
 * shape over HTTP): RS256 only, {@code iss} is the derived issuer ({@link Issuer#accepted()}),
 * {@code aud} includes {@link TokenService#PLATFORM_AUDIENCE} — which every token minted here
 * carries — and {@code exp} and {@code sub} are required.
 *
 * <p><b>Reads only, with three exceptions.</b> No write route accepts a bearer: an agent keeps every
 * read and gains no write (user ruling 2026-09-12), and a write here moves a credential. The first
 * exception is {@code POST /idp/api/gc/service-clients} ({@code IdpGcController}, qits-878), and
 * only for a {@code qits:system} bearer whose {@code sub} is itself a service client: that door can
 * only remove credentials, never issue or change one, so a bearer there grants no new access.
 *
 * <p>The second is the admin doors — {@code POST /idp/api/register-tokens} and {@code DELETE
 * /idp/api/users/{username}} (user ruling 2026-10-15, qits-1260) — and only for a <b>person's</b>
 * bearer holding {@code qits:admin}, whose {@code sub} is an account that still holds it ({@link
 * AdminCaller}). That bearer is the CLI token of somebody who could do the same from their browser
 * session; a machine bearer ({@code qits:system}, {@code qits:agent}) is refused there.
 *
 * <p>The third is {@code DELETE /idp/api/remembered-devices/{id}} (qits-1944, {@code
 * IdpRememberedDevicesController}), and only for a <b>person's CLI bearer</b> — {@code
 * credential_type=cli}, whose {@code sub} is an existing account — revoking one of <i>that
 * account's own</i> remembered devices. Like the gc door it can only take access away, and only
 * from the bearer's own person. Every other bearer is refused there, the listing beside it
 * included.
 *
 * <p>Do not widen any of the three exceptions to any other write, or to any other caller.
 *
 * <p>{@code GET /idp/api/user-subjects} (qits-2725) is a read, so it is none of the three: it takes
 * a {@code qits:admin} person's bearer, a {@code qits:desk-admin} one or a {@code qits:system} one
 * (qits-2999) ({@link AdminCaller#requireConfiguring}); a {@code qits:agent} bearer is 403.
 */
@ApplicationScoped
public class BearerCaller {

  private static final String SCHEME = "bearer";

  @Inject SigningKeys signingKeys;

  @Inject Issuer issuer;

  @Inject CommissionedTokens commissionedTokens;

  @Inject TokenService tokenService;

  /** True when the header is a {@code Bearer} one — the caller routes on this, before verifying. */
  public static boolean isBearer(String authorization) {
    if (authorization == null) {
      return false;
    }
    // The scheme alone counts, token or not: an empty "Bearer " arrives trimmed to "Bearer", and
    // it is still a bearer that failed, not a Basic pair that is missing.
    String value = authorization.trim();
    return value.regionMatches(true, 0, SCHEME, 0, SCHEME.length())
        && (value.length() == SCHEME.length()
            || Character.isWhitespace(value.charAt(SCHEME.length())));
  }

  /**
   * Verify the bearer and require at least one of {@code roles} in its {@code groups}.
   *
   * @return the verified claims
   * @throws OAuthException {@code invalid_token} (401) when the token does not verify, {@code
   *     access_denied} (403) when it does and holds none of the roles
   */
  public JwtClaims requireAnyRole(String authorization, String... roles) {
    JwtClaims claims = verified(authorization);
    List<String> groups;
    try {
      groups = Optional.ofNullable(claims.getStringListClaimValue("groups")).orElse(List.of());
    } catch (MalformedClaimException e) {
      throw OAuthException.invalidToken("the bearer's groups claim is not a list of strings");
    }
    for (String role : roles) {
      if (groups.contains(role)) {
        return claims;
      }
    }
    throw OAuthException.accessDenied("the bearer lacks every role of " + List.of(roles));
  }

  /**
   * Verify the bearer and answer its claims, holding no role check — for a door that decides by
   * another claim ({@code IdpRememberedDevicesController} reads {@code credential_type} and {@code
   * sub}).
   *
   * @throws OAuthException {@code invalid_token} (401) when the token does not verify
   */
  public JwtClaims verify(String authorization) {
    return verified(authorization);
  }

  private JwtClaims verified(String authorization) {
    if (!isBearer(authorization)) {
      throw OAuthException.invalidToken("a bearer token is required");
    }
    String jwt = authorization.trim().substring(SCHEME.length()).trim();
    if (TokenValue.isToken(jwt)) {
      return commissionedTokens
          .introspect(jwt)
          .flatMap(tokenService::commissionedSubject)
          .map(BearerCaller::claimsOf)
          .orElseThrow(
              () -> OAuthException.invalidToken("the bearer is not a live token from this idp"));
    }
    return verifiedToken(jwt)
        .orElseThrow(
            () -> OAuthException.invalidToken("the bearer is not a valid token from this idp"));
  }

  /**
   * The same verification as a bearer gets, for a bare JWT that did not arrive as one — the token
   * exchange's {@code subject_token} ({@code IdpTokenController}). Empty for anything that is not a
   * token this idp issued and still honours; the caller decides what that refusal is called.
   */
  public Optional<JwtClaims> verifiedToken(String jwt) {
    if (jwt == null || jwt.isBlank()) {
      return Optional.empty();
    }
    try {
      return Optional.of(
          new JwtConsumerBuilder()
              .setVerificationKeyResolver(new PublishedKeys(signingKeys.published()))
              .setJwsAlgorithmConstraints(
                  new AlgorithmConstraints(
                      ConstraintType.PERMIT, AlgorithmIdentifiers.RSA_USING_SHA256))
              // The one derived issuer. See Issuer#accepted.
              .setExpectedIssuers(true, issuer.accepted())
              .setExpectedAudience(TokenService.PLATFORM_AUDIENCE)
              .setRequireExpirationTime()
              .setRequireSubject()
              .build()
              .processToClaims(jwt));
    } catch (InvalidJwtException e) {
      return Optional.empty();
    }
  }

  /** A commissioned token's claims, as the JWT its introspection mints would carry them. */
  private static JwtClaims claimsOf(Map<String, Object> claims) {
    JwtClaims jwt = new JwtClaims();
    claims.forEach(jwt::setClaim);
    return jwt;
  }

  /** The published key whose {@code kid} the token names; no kid, or an unknown one, verifies nothing. */
  private record PublishedKeys(List<SigningKey> keys) implements VerificationKeyResolver {
    @Override
    public Key resolveKey(JsonWebSignature jws, List<JsonWebStructure> nestingContext)
        throws org.jose4j.lang.UnresolvableKeyException {
      String kid = jws.getKeyIdHeaderValue();
      return keys.stream()
          .filter(key -> key.kid().equals(kid))
          .map(SigningKey::publicKey)
          .findFirst()
          .orElseThrow(
              () -> new org.jose4j.lang.UnresolvableKeyException("no published key " + kid));
    }
  }
}
