package eu.wohlben.qits.idp.control;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The fixed code map itself, without a process around it (D3/D12 of the epic qits-540 dossier,
 * "Plan (as of 2026-09-13)": a commission's roles are code, never configuration).
 * {@code CommissionedGitRefsTest} checks the same lines through minted tokens end to end.
 */
public class CommissionRolesTest {

  @Test
  public void eachShippedKindHasItsFixedRole() {
    assertEquals(List.of("qits:agent"), CommissionRoles.forKind("workspace"));
    assertEquals(List.of("qits:agent"), CommissionRoles.forKind("agent-container"));
    // An ADMIN workspace's container credential (it holds the host docker socket): an agent, plus
    // the role every qits:admin door also admits by name (qits-628 follow-up).
    assertEquals(
        List.of("qits:agent", "qits:admin-agent"), CommissionRoles.forKind("workspace-admin"));
    assertEquals(List.of("qits:agent"), CommissionRoles.forKind("refinement"));
    // One principal per front-desk session, instead of sharing the desk container's
    // agent-container token (qits-1482).
    assertEquals(List.of("qits:agent"), CommissionRoles.forKind("desk-session"));
    // One principal per named agent of a project (qits-2154): qits:agent and nothing else — the
    // same role as desk-session, deliberately, since what separates a named agent from the desk is
    // its context kind, not a different role. Tooling that tells the two apart does so by kind.
    assertEquals(List.of("qits:agent"), CommissionRoles.forKind("named-agent"));
    // One long-running agent of a project (qits-2518), under a fixed subject: qits:agent and
    // nothing else.
    assertEquals(List.of("qits:agent"), CommissionRoles.forKind("project-agent"));
    // The project's own delivery loop (qits-1440): an agent, plus qits:desk — admitted on
    // dispatch, prompt delivery and approve, always bound to the token's project claim — and
    // (qits-1621) qits:desk-admin, admitted wherever qits:admin-agent is named.
    assertEquals(
        List.of("qits:agent", "qits:desk", "qits:desk-admin"),
        CommissionRoles.forKind("desk-delivery"));
    assertEquals(List.of("qits:ci-run"), CommissionRoles.forKind("ci-run"));
    // The bootstrap's own publishing identity holds the CI publisher's role, because publishing to
    // qits-artifacts is CI's door (user ruling 2026-09-13). It is short-lived: the bootstrap
    // deletes it when its publish phase ends.
    assertEquals(List.of("qits:ci-run"), CommissionRoles.forKind("bootstrap-publish"));
    // A qits-system execution target's own identity and its registration credential (epic
    // qits-1481): each its own role, distinct from qits:agent.
    assertEquals(
        List.of("qits:target-runner"), CommissionRoles.forKind("target-runner"));
    assertEquals(
        List.of("qits:target-runner-registration"),
        CommissionRoles.forKind("target-runner-registration"));
    assertNotEquals(List.of("qits:agent"), CommissionRoles.forKind("target-runner"));
    assertNotEquals(
        List.of("qits:agent"), CommissionRoles.forKind("target-runner-registration"));
    // A qits-system execution target's read-only git-mirror sidecar (qits-3003): the plain agent
    // role, like workspace — it names no project and no Git refs.
    assertEquals(List.of("qits:agent"), CommissionRoles.forKind("node-mirror"));
  }

  @Test
  public void onlyTheAdminWorkspaceKindCarriesTheAdminAgentRole() {
    // qits:admin-agent is issued by this one line and nowhere else: a plain workspace, and every
    // other shipped kind, stays without it.
    for (String kind :
        List.of(
            "workspace",
            "agent-container",
            "refinement",
            "desk-session",
            "named-agent",
            "project-agent",
            "ci-run",
            "bootstrap-publish",
            "target-runner",
            "target-runner-registration",
            "node-mirror")) {
      assertFalse(CommissionRoles.forKind(kind).contains("qits:admin-agent"), kind);
      assertFalse(CommissionRoles.forKind(kind).contains("qits:admin"), kind);
    }
    assertFalse(
        CommissionRoles.forKind("workspace-admin").contains("qits:admin"),
        "an admin workspace's agent is not a person: it never holds qits:admin itself");
  }

  @Test
  public void onlyDeskDeliveryGetsTheDeskAdminRole() {
    // qits:desk-admin (epic qits-1621) is issued by this one line and nowhere else: every other
    // shipped kind, including workspace-admin, stays without it.
    for (String kind :
        List.of(
            "workspace",
            "workspace-admin",
            "agent-container",
            "refinement",
            "desk-session",
            "named-agent",
            "project-agent",
            "ci-run",
            "bootstrap-publish",
            "target-runner",
            "target-runner-registration",
            "node-mirror")) {
      assertFalse(CommissionRoles.forKind(kind).contains("qits:desk-admin"), kind);
    }
    assertTrue(CommissionRoles.forKind("desk-delivery").contains("qits:desk-admin"));
  }

  @Test
  public void anUnknownKindGetsNoRoleAtAll() {
    // D12: unknown kind -> no role, not a refusal — the credential still mints, with only its own
    // clients/<id> self-role.
    assertEquals(List.of(), CommissionRoles.forKind("some-other-kind"));
    assertEquals(List.of(), CommissionRoles.forKind(null));
    assertEquals(List.of(), CommissionRoles.forKind(""));
    // Case matters: the shipped map is keyed on the exact lowercase spelling.
    assertEquals(List.of(), CommissionRoles.forKind("Workspace"));
    assertEquals(List.of(), CommissionRoles.forKind("Workspace-Admin"));
  }
}
