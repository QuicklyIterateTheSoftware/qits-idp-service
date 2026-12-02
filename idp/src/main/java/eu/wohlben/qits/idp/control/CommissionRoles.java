package eu.wohlben.qits.idp.control;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The fixed roles of a commissioned credential, by its context kind (D12 of
 * epic qits-540, dossier page "Plan (as of 2026-09-13)": roles are code, not configuration).
 *
 * <p><b>A commissioned credential no longer inherits its owner's roles.</b> Under the open calling
 * model {@code qits:system} is for service-to-service calls, and a commission is not a service — it
 * is a dynamic context a service provisioned, so it gets the kind's own role or none at all.
 * Thirteen kinds carry a role:
 *
 * <ul>
 *   <li>{@code workspace}, {@code agent-container}, {@code refinement}, {@code desk-session}
 *       (qits-1482, a project's front desk: one principal per desk session rather than sharing the
 *       desk container's {@code agent-container} token), {@code named-agent} (qits-2154, one
 *       principal per named agent of a project — the pilot is {@code ui-builder}, a kept session
 *       beside the desk's — deliberately NOT {@code desk-session}, because tooling treats a
 *       desk-session token as the desk and the platform must tell a named agent's writes from the
 *       desk's by subject), {@code project-agent} (qits-2518, one long-running agent of a
 *       project, commissioned under a fixed subject {@code tok-project-agent-<project>-<agent>}
 *       and rotated in place by {@link CommissionedTokens} — likewise never {@code named-agent} or
 *       {@code desk-session}) and {@code node-mirror} (qits-3003, a qits-system execution target's
 *       read-only git-mirror sidecar — it names no project and no Git refs, like {@code
 *       target-runner}) get {@code qits:agent};
 *   <li>{@code workspace-admin} gets {@code qits:agent} and {@code qits:admin-agent} — the
 *       credential of an ADMIN workspace's container, the one that holds the host's docker socket.
 *       {@code qits:admin-agent} is the owner's role for an admin workspace's agent (qits-628
 *       follow-up, owner's request 2026-10-07): it is admitted wherever {@code qits:admin} is,
 *       named explicitly next to every such check, until the doors that must stay human-only drop
 *       it one by one. It is issued here and nowhere else — never to a person, never by
 *       configuration;
 *   <li>{@code desk-delivery} gets {@code qits:agent}, {@code qits:desk} and {@code
 *       qits:desk-admin} — the project's own delivery loop (qits-1440). {@code qits:desk} is
 *       admitted on dispatch, prompt delivery and approve, and is always bound to the token's
 *       {@code project} claim. {@code qits:desk-admin} (epic qits-1621) is admitted wherever {@code
 *       qits:admin-agent} is named — literal parity, checked by {@code DeskAdminParityRules} in
 *       {@code qits-arch-rules} — except the git-receive-pack door, which never admits it: the desk
 *       already reaches {@code /git/*} through {@code qits:agent}, and {@code RefScopeHook} refuses
 *       any push from a token whose groups contain {@code qits:desk-admin}. It is issued here and
 *       nowhere else. A desk-admin therefore reaches every door an admin-agent reaches, but stays
 *       bound to its project wherever a door binds the desk to one;
 *   <li>{@code ci-run} and {@code bootstrap-publish} get {@code qits:ci-run} — since the CI-runners
 *       campaign's closing release (qits-444, 2026-09-30), qits-ci commissions {@code ci-run} as a
 *       token ({@link CommissionedTokens}) rather than as a client; {@code bootstrap-publish} is
 *       still commissioned as a client, unchanged;
 *   <li>{@code target-runner} gets {@code qits:target-runner} — a qits-system execution target's
 *       own identity (epic qits-1481), distinct from every other runner kind and from {@code
 *       qits:agent};
 *   <li>{@code target-runner-registration} gets {@code qits:target-runner-registration} — the
 *       narrower credential a target registers itself with, and nothing more.
 * </ul>
 *
 * <p>The same map applies to a commissioned token ({@link CommissionedTokens}) as to a commissioned
 * client: the kind decides the roles, whichever credential carries it. <b>Every other
 * kind — including one this service has never heard of — gets no role</b>, only its own {@code
 * clients/<id>} self-role, and that is deliberate rather than a refusal: keeping this a plain map,
 * with no reserved-namespace check needed, is what {@code D12} bought by making an unknown kind
 * harmless instead of an error a test has to route around.
 *
 * <p><b>{@code bootstrap-publish} is the one kind that is not what its role's name says</b>, and the
 * reason is worth keeping next to the map. Publishing to qits-artifacts is CI's alone (user ruling
 * 2026-09-13, "only CI may publish"), so the anonymous publishing door is closed and {@code
 * qits:ci-run} is the only role that opens it. The bootstrap still has to publish once, before any
 * CI exists to do it for it — so it commissions <i>itself</i> a credential of this kind, with {@code
 * gitRefs: []} (it may push nothing), uses it for its publish phase, and <b>deletes it when that
 * phase ends</b> — a credential may always hand itself back, whatever role its kind gives it. The
 * identity is therefore short-lived by construction and no permanent publishing identity is left
 * behind; nothing here enforces that lifetime, the bootstrap does.
 *
 * <p>Only the roles are fixed here. A commission's claims are its own (D3, no owner merge — see
 * {@code CommissionedClaims}), and its audience is {@code qits-platform} like every token's. Both
 * are {@link ClientRegistry}'s and {@link TokenService}'s.
 */
public final class CommissionRoles {

  private static final List<String> AGENT = List.of("qits:agent");

  /**
   * An admin workspace's agent: everything an agent is, plus the role every {@code qits:admin} door
   * also admits by name (qits-628 follow-up). See the class javadoc.
   */
  private static final List<String> ADMIN_AGENT = List.of("qits:agent", "qits:admin-agent");

  /**
   * The project's own delivery loop (qits-1440): an agent, plus {@code qits:desk}, admitted on
   * dispatch, prompt delivery and approve and always bound to the token's {@code project} claim,
   * plus {@code qits:desk-admin} (epic qits-1621), admitted wherever {@code qits:admin-agent} is
   * named, except the git-receive-pack door. See the class javadoc.
   */
  private static final List<String> DESK_DELIVERY =
      List.of("qits:agent", "qits:desk", "qits:desk-admin");

  private static final List<String> CI_RUN = List.of("qits:ci-run");

  private static final List<String> TARGET_RUNNER = List.of("qits:target-runner");

  private static final List<String> TARGET_RUNNER_REGISTRATION =
      List.of("qits:target-runner-registration");

  /**
   * Looked up by key and never iterated, which is why {@link Map#ofEntries} is safe here: its
   * iteration order is salted per JVM, so a reader that ever walks this map must sort or keep its
   * own order. {@code Map.of}'s ten-argument overload is the varargs limit, not a design choice —
   * {@code ofEntries} is what a twelfth (and any later) kind moves to.
   */
  private static final Map<String, List<String>> SHIPPED =
      Map.ofEntries(
          Map.entry("workspace", AGENT),
          // An ADMIN workspace's container credential: it holds the host's docker socket, so its
          // agent is admitted wherever qits:admin is (qits-628 follow-up).
          Map.entry("workspace-admin", ADMIN_AGENT),
          Map.entry("agent-container", AGENT),
          Map.entry("refinement", AGENT),
          // One principal per front-desk session, instead of sharing the desk container's
          // agent-container token (qits-1482).
          Map.entry("desk-session", AGENT),
          // One principal per named agent of a project (qits-2154), the pilot being ui-builder
          // beside the desk. Deliberately qits:agent and nothing else — never desk-session, so
          // tooling that treats a desk-session token as the desk cannot mistake a named agent's
          // writes for the desk's.
          Map.entry("named-agent", AGENT),
          // One long-running agent of a project (qits-2518), under a fixed subject that survives
          // its container's recreation. qits:agent and nothing else — never named-agent or
          // desk-session, so its writes are told apart from both by subject and kind.
          Map.entry("project-agent", AGENT),
          // The project's own delivery loop (qits-1440): an agent, plus qits:desk and (qits-1621)
          // qits:desk-admin. See the class javadoc.
          Map.entry("desk-delivery", DESK_DELIVERY),
          Map.entry("ci-run", CI_RUN),
          // The bootstrap's own publishing identity, for its publish phase only — same role as the
          // CI publisher because publishing is CI's door, deleted by the bootstrap at the end of
          // that phase. See the class javadoc.
          Map.entry("bootstrap-publish", CI_RUN),
          // A qits-system execution target's own identity (epic qits-1481), and the narrower one it
          // registers itself with. Neither is any other runner kind, so neither holds another
          // runner's role.
          Map.entry("target-runner", TARGET_RUNNER),
          Map.entry("target-runner-registration", TARGET_RUNNER_REGISTRATION),
          // A qits-system execution target's read-only git-mirror sidecar (qits-3003): qits:agent
          // and nothing else, like any other agent kind — it names no project and no Git refs.
          Map.entry("node-mirror", AGENT));

  private CommissionRoles() {}

  /** This kind's fixed role, or empty when it has none (D12) — never null. */
  public static List<String> forKind(String contextKind) {
    if (contextKind == null) {
      return List.of();
    }
    return Optional.ofNullable(SHIPPED.get(contextKind)).orElse(List.of());
  }
}
