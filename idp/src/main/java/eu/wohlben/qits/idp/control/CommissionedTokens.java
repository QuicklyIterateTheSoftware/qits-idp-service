package eu.wohlben.qits.idp.control;

import eu.wohlben.qits.db.DbRetry;
import eu.wohlben.qits.id.Ids;
import eu.wohlben.qits.idp.control.DynamicClients.Context;
import eu.wohlben.qits.idp.entity.IdpToken;
import eu.wohlben.qits.idp.error.OAuthException;
import eu.wohlben.qits.idp.persistence.IdpTokenRepository;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * Commissioned tokens: the third credential beside service clients and commissioned clients — an
 * opaque bearer, verified here on every use.
 *
 * <p><b>Why a third credential.</b> A commissioned client is an id and a secret that mints JWTs,
 * and a JWT is verified offline against the JWKS: deleting the client stops the minting, but a
 * token it minted a second earlier keeps working until its {@code exp} (the grace recorded on
 * {@code qits.idp.token-ttl-seconds}). A commissioned token has no claims inside it at all. The
 * only way to learn anything from one is to ask here, so the row is the single truth, and deleting
 * it is revocation that is immediate for the very next introspection.
 *
 * <p><b>The lifetime is the context's.</b> The owner that commissioned the token deletes it when
 * the context ends, or the token hands itself back. Deleting the row is the revocation.
 *
 * <p><b>An owner may also give a token an expiry</b> (qits-3509): {@code expiresIn} seconds at
 * commission time, at most {@code qits.idp.token-max-expires-in-seconds}. It is a backstop for an
 * owner that dies before it deletes: past {@code expiresAt} the token no longer introspects, so
 * nothing accepts it, and the JWT an introspection mints never outlives it. The check is lazy, as
 * for sessions: the row stays, and the owner's listing shows it with its {@code expiresAt}, until
 * the owner deletes it. A commission without {@code expiresIn} has no expiry, as before.
 *
 * <p><b>What a token carries is decided exactly as for a commissioned client of the same kind.</b>
 * The same kind and context rules ({@link Context}), the same claims rule ({@link
 * CommissionedClaims}), the same Git-refs rule ({@link GitRefs}), and at introspection the same
 * roles ({@link CommissionRoles#forKind}) — never the owner's. Only a service client commissions
 * one; that check is at the boundary, on the caller's credentials.
 *
 * <p><b>The value is never logged, never stored, never announced.</b> It exists in the commission
 * answer and nowhere else; the row holds {@link TokenValue#hash}. Log lines name the subject.
 *
 * <p><b>A fixed-subject kind ({@link #FIXED_SUBJECT_KINDS}) is commissioned once and then
 * rotated</b> (qits-2518). Its subject is {@code tok-<kind>-<contextId>}, verbatim — no slug, no
 * random tail — because the subject IS the principal other services remember, and it must stay the
 * same across a container's recreations. A second commission by the same owner replaces the row's
 * value, claims, Git refs and {@code createdAt} in place, so the old value stops introspecting at
 * once; a commission by any other owner is a 409, never a second row.
 */
@ApplicationScoped
public class CommissionedTokens {

  private static final Logger LOG = Logger.getLogger(CommissionedTokens.class);

  /**
   * The prefix every token subject carries. It keeps a token's {@code sub} disjoint from a
   * commissioned client's {@code dyn-…} and from every service client's name, so a resource service
   * reading {@code sub} — or a self-role {@code clients/tok-…} — can never mistake one for another.
   */
  public static final String SUBJECT_PREFIX = "tok-";

  /**
   * The kinds whose subject is fixed by the context rather than unique per commission (qits-2518):
   * {@code project-agent} is one long-running agent of a project, and its subject is the identity
   * the platform keeps attributing that agent's work to, so it must not change when the agent's
   * container is recreated and its token commissioned again.
   */
  static final Set<String> FIXED_SUBJECT_KINDS = Set.of("project-agent");

  /**
   * A fixed-subject kind's context id: {@code <project>-<agent>}, each a lowercase slug, the
   * project at most 63 characters and the agent at most 32 — so the subject always fits its 128-character
   * column and reads as exactly what it names.
   */
  private static final Pattern FIXED_CONTEXT_ID =
      Pattern.compile("[a-z][a-z0-9-]{0,62}-[a-z][a-z0-9-]{0,31}");

  /**
   * A row as everything outside persistence sees it — a record, so nothing caches a live entity.
   * Never the hash: nothing outside this class has a use for it.
   *
   * @param claims the claims this commission stated, already parsed; empty is the ordinary case
   * @param gitRefs the Git refs this token may push; null when no list was stated, empty for "push
   *     nothing"
   * @param expiresAt when the token stops working; null when it has no expiry
   */
  public record StoredToken(
      UUID id,
      String subject,
      String owner,
      String contextKind,
      String contextId,
      Map<String, String> claims,
      List<String> gitRefs,
      Instant createdAt,
      Instant expiresAt) {}

  /** A fresh commission, with the value that exists only in this answer. */
  public record Commissioned(StoredToken token, String value) {}

  @Inject IdpTokenRepository repository;

  /** The longest {@code expiresIn} a commission may ask for. See the key's comment. */
  @ConfigProperty(name = "qits.idp.token-max-expires-in-seconds")
  long maxExpiresInSeconds;

  /** A token with no expiry: {@link #commission(String, String, String, Map, List, Long)}. */
  public Commissioned commission(
      String owner,
      String contextKind,
      String contextId,
      Map<String, String> claims,
      List<String> gitRefs) {
    return commission(owner, contextKind, contextId, claims, gitRefs, null);
  }

  /**
   * Commission a token for one context.
   *
   * @param owner the client id of the caller, already authenticated as a service client
   * @param claims what this context is about, or null/empty for none — see {@link
   *     CommissionedClaims}
   * @param gitRefs the Git refs the token may push, or null for "no scope stated" — see {@link
   *     GitRefs}
   * @param expiresIn seconds from now until the token stops working, or null for no expiry
   * @throws OAuthException {@code invalid_request} (400) when the kind or id is not one this
   *     service will put in a subject and a row, a stated claim is not one it will grant, the Git
   *     refs break a rule, or {@code expiresIn} is not between 1 and the server maximum
   */
  public Commissioned commission(
      String owner,
      String contextKind,
      String contextId,
      Map<String, String> claims,
      List<String> gitRefs,
      Long expiresIn) {
    // Every rule is checked BEFORE anything is generated or written, exactly as for a commissioned
    // client: a refusal costs the caller a 400 and leaves no row and no value behind.
    Context context = Context.validated(contextKind, contextId);
    Map<String, String> stated = CommissionedClaims.stated(claims);
    List<String> refs = GitRefs.stated(gitRefs);
    checkExpiresIn(expiresIn);
    // To the microsecond, as the store keeps it, so the answer and a later listing agree.
    Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
    Instant expiresAt = expiresIn == null ? null : now.plusSeconds(expiresIn);

    if (FIXED_SUBJECT_KINDS.contains(context.kind())) {
      return commissionFixed(owner, context, stated, refs, now, expiresAt);
    }

    String value = TokenValue.mint();
    IdpToken row = new IdpToken();
    row.id = Ids.newId();
    row.subject = newSubject(context);
    row.tokenHash = TokenValue.hash(value);
    row.owner = owner;
    row.contextKind = context.kind();
    row.contextId = context.id();
    row.claims = CommissionedClaims.format(stated);
    row.gitRefs = GitRefs.format(refs);
    row.createdAt = now;
    row.expiresAt = expiresAt;

    // A bare insert, so DbRetry.inNewTx rather than DbRetry.call, for the reason DynamicClients
    // gives: a commit whose acknowledgement was lost is REPORTED, not repeated, because repeating
    // it would leave a second live token in the store that no owner ever heard of.
    DbRetry.runInNewTx("commission an idp token", () -> repository.persist(row));

    StoredToken stored = toStored(row);
    // The subject, never the value; the claim names and the ref count, never their values — the
    // same rule as a commissioned client's log line, for the same reasons.
    LOG.infof(
        "commissioned token %s for owner %s, context kind %s, scoped by %s, git refs %s, expires %s",
        LoggableClientId.of(stored.subject()),
        LoggableClientId.of(owner),
        stored.contextKind(),
        stated.isEmpty() ? "nothing" : stated.keySet(),
        refs == null ? "not stated" : refs.size() + " entries",
        expiresAt == null ? "never" : expiresAt);
    return new Commissioned(stored, value);
  }

  /**
   * The rule for {@code expiresIn}: null, or 1 up to {@code qits.idp.token-max-expires-in-seconds}.
   * A larger value is refused rather than cut down, so an owner never holds a token that ends
   * sooner than it asked for without being told.
   */
  private void checkExpiresIn(Long expiresIn) {
    if (expiresIn == null) {
      return;
    }
    if (expiresIn < 1 || expiresIn > maxExpiresInSeconds) {
      throw OAuthException.invalidRequest(
          "expiresIn must be between 1 and " + maxExpiresInSeconds + " seconds");
    }
  }

  /**
   * Commission — or rotate — the one token of a fixed-subject kind (qits-2518).
   *
   * <p>The row is read by its subject under a row lock and, when it is the caller's, rewritten in
   * the same transaction: a new value hash (so the old value finds nothing on its very next
   * introspection), the newly stated claims and Git refs, and {@code createdAt} set to now as the
   * rotation time. The row id stays. When the row is another owner's the answer is a 409 and
   * nothing is written.
   *
   * <p>Two first commissions racing each other both find nothing and both insert; the unique index
   * on {@code subject} refuses the second, and that one is retried once — finding the row the
   * first wrote, which it then rotates or is refused, exactly as if it had arrived a moment later.
   */
  private Commissioned commissionFixed(
      String owner,
      Context context,
      Map<String, String> stated,
      List<String> refs,
      Instant now,
      Instant expiresAt) {
    if (!FIXED_CONTEXT_ID.matcher(context.id()).matches()) {
      throw OAuthException.invalidRequest(
          "contextId of a "
              + context.kind()
              + " token must be <project>-<agent>: lowercase slugs, the project at most 63"
              + " characters and the agent at most 32");
    }
    String subject = SUBJECT_PREFIX + context.kind() + "-" + context.id();
    String value = TokenValue.mint();

    Fixed outcome;
    try {
      outcome = rotateOrInsert(owner, context, subject, value, stated, refs, now, expiresAt);
    } catch (RuntimeException e) {
      if (!isConstraintViolation(e)) {
        throw e;
      }
      // Another commission of this subject won the insert between our read and our write.
      outcome = rotateOrInsert(owner, context, subject, value, stated, refs, now, expiresAt);
    }
    if (outcome.heldBy() != null) {
      LOG.warnf(
          "token commission refused: %s is held by %s, not %s",
          LoggableClientId.of(subject),
          LoggableClientId.of(outcome.heldBy()),
          LoggableClientId.of(owner));
      throw OAuthException.conflict("subject " + subject + " is held by another commissioner");
    }
    StoredToken stored = outcome.token();
    LOG.infof(
        "%s token %s for owner %s, context kind %s, scoped by %s, git refs %s",
        outcome.rotated() ? "rotated" : "commissioned",
        LoggableClientId.of(stored.subject()),
        LoggableClientId.of(owner),
        stored.contextKind(),
        stated.isEmpty() ? "nothing" : stated.keySet(),
        refs == null ? "not stated" : refs.size() + " entries");
    return new Commissioned(stored, value);
  }

  /** What one attempt at a fixed-subject commission found: a token, or the owner holding it. */
  private record Fixed(StoredToken token, boolean rotated, String heldBy) {}

  /**
   * One transaction: lock the subject's row if there is one, then rotate it, refuse, or insert.
   * Not retried by {@link DbRetry} past a commit, for the reason {@link #commission} gives.
   */
  private Fixed rotateOrInsert(
      String owner,
      Context context,
      String subject,
      String value,
      Map<String, String> stated,
      List<String> refs,
      Instant now,
      Instant expiresAt) {
    return DbRetry.inNewTx(
        "commission a fixed-subject idp token",
        () -> {
          IdpToken row = repository.findBySubjectForUpdate(subject);
          boolean rotated = row != null;
          if (rotated && !row.owner.equals(owner)) {
            return new Fixed(null, false, row.owner);
          }
          if (!rotated) {
            row = new IdpToken();
            row.id = Ids.newId();
            row.subject = subject;
            row.owner = owner;
            row.contextKind = context.kind();
            row.contextId = context.id();
          }
          row.tokenHash = TokenValue.hash(value);
          row.claims = CommissionedClaims.format(stated);
          row.gitRefs = GitRefs.format(refs);
          row.createdAt = now;
          row.expiresAt = expiresAt;
          if (!rotated) {
            repository.persist(row);
          }
          // Flush inside the body, so a unique-index refusal surfaces here as a statement failure
          // rather than at commit.
          repository.flush();
          return new Fixed(toStored(row), rotated, null);
        });
  }

  private static boolean isConstraintViolation(Throwable e) {
    for (Throwable t = e; t != null; t = t.getCause()) {
      if (t instanceof org.hibernate.exception.ConstraintViolationException) {
        return true;
      }
    }
    return false;
  }

  /**
   * The live token behind this value, or empty.
   *
   * <p><b>A value that is not shaped like a token costs nothing</b>: no hash and no store read, so
   * a JWT or a stray header sent here by mistake is answered in memory. Otherwise the value is
   * hashed and looked up by that hash. A token past its {@code expiresAt} is answered like a
   * deleted one: empty.
   *
   * <p><b>There is no cache, deliberately.</b> {@link DynamicClients} caches because a token
   * request is the platform's whole call graph; this read is behind the edge's own short cache
   * instead, and the promise it keeps is the opposite one — a deleted row is refused on the very
   * next call. A cache here would turn that into "after the entry ages out", which is the JWT's
   * {@code exp} problem this credential exists to avoid.
   */
  public Optional<StoredToken> introspect(String value) {
    if (!TokenValue.isToken(value)) {
      return Optional.empty();
    }
    String hash = TokenValue.hash(value);
    StoredToken found =
        DbRetry.inNewTx(
            "introspect an idp token",
            () -> {
              IdpToken row = repository.findByHash(hash);
              return row == null || expired(row, Instant.now()) ? null : toStored(row);
            });
    // DEBUG only: this runs on every edge cache miss, and the subject is all that is worth naming.
    if (found == null) {
      LOG.debug("token introspection found no live token");
    } else {
      LOG.debugf("token introspection resolved %s", LoggableClientId.of(found.subject()));
    }
    return Optional.ofNullable(found);
  }

  /**
   * One owner's live tokens — the reconciliation read, and the only listing there is. Straight to
   * the store: a caller comparing this against its own live contexts is asking what exists.
   */
  public List<StoredToken> listOwned(String owner) {
    return DbRetry.inNewTx(
        "list commissioned idp tokens",
        () -> repository.listOwnedBy(owner).stream().map(CommissionedTokens::toStored).toList());
  }

  /**
   * Replace the Git refs of one token. Only its owner may; the token itself may not hand itself a
   * new scope.
   *
   * <p>The next introspection carries the new list — the edge's 15 s introspection cache is the
   * only thing that bounds when that is seen, same as {@link DynamicClients#replaceGitRefs}.
   *
   * @return the updated token, or empty when there is no such row or {@code owner} does not own it
   *     — one answer for both, as for delete
   * @throws OAuthException {@code invalid_request} (400) when the list breaks a rule. Checked
   *     before the row is read, so this answer says nothing about whether the token exists.
   */
  public Optional<StoredToken> replaceGitRefs(UUID id, String owner, List<String> gitRefs) {
    if (gitRefs == null) {
      // "No list" would widen the token back to its roles, so a replace always states one.
      throw OAuthException.invalidRequest(
          "gitRefs is required; send [] for a token that may push nothing");
    }
    List<String> refs = GitRefs.stated(gitRefs);
    if (id == null || owner == null) {
      return Optional.empty();
    }
    StoredToken updated =
        DbRetry.inNewTx(
            "replace the git refs of an idp token",
            () -> {
              IdpToken row = repository.findById(id);
              if (row == null || !row.owner.equals(owner)) {
                return null;
              }
              row.gitRefs = GitRefs.format(refs);
              return toStored(row);
            });
    if (updated == null) {
      LOG.warnf(
          "git refs change refused: %s does not own %s, or it does not exist",
          LoggableClientId.of(owner), id);
      return Optional.empty();
    }
    LOG.infof(
        "replaced the git refs of token %s, by %s: %d entries",
        LoggableClientId.of(updated.subject()), LoggableClientId.of(owner), refs.size());
    return Optional.of(updated);
  }

  /**
   * Delete the token, if {@code caller} is allowed to.
   *
   * <p>Allowed is the owner that commissioned it, or the token itself — {@code caller} equal to its
   * own subject, which is how the boundary names a token that presented itself. Anyone else gets
   * the same answer as an id that does not exist, the rule {@link DynamicClients#decommission}
   * keeps, so nobody learns which contexts other services hold.
   *
   * @return false when there is no such row, or the caller may not delete it
   */
  public boolean delete(UUID id, String caller) {
    if (id == null || caller == null) {
      return false;
    }
    String deleted =
        DbRetry.inNewTx(
            "delete an idp token",
            () -> {
              IdpToken row = repository.findById(id);
              if (row == null || !(row.owner.equals(caller) || row.subject.equals(caller))) {
                return null;
              }
              repository.delete(row);
              return row.subject;
            });
    if (deleted == null) {
      LOG.warnf(
          "token delete refused: %s does not own %s, or it does not exist",
          LoggableClientId.of(caller), id);
      return false;
    }
    LOG.infof("deleted token %s, by %s", LoggableClientId.of(deleted), LoggableClientId.of(caller));
    return true;
  }

  /** Past its expiry. A row without one never expires. */
  private static boolean expired(IdpToken row, Instant now) {
    return row.expiresAt != null && !row.expiresAt.isAfter(now);
  }

  private static StoredToken toStored(IdpToken row) {
    return new StoredToken(
        row.id,
        row.subject,
        row.owner,
        row.contextKind,
        row.contextId,
        CommissionedClaims.parse(row.claims),
        GitRefs.parse(row.gitRefs),
        row.createdAt,
        row.expiresAt);
  }

  /**
   * {@code tok-<kind>-<context slug>-<random>} — the commissioned client's grammar with its own
   * prefix, so an operator reads a token's context off a listing the same way, and a 128-bit tail
   * keeps two tokens for one context apart.
   */
  private static String newSubject(Context context) {
    return SUBJECT_PREFIX
        + context.kind()
        + "-"
        + DynamicClients.slug(context.id())
        + "-"
        + RandomSecret.bytes(16);
  }
}
