package eu.wohlben.qits.idp.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * The browser boundary composed from one stated domain, and the return-host allow-list — which is
 * the only thing standing between a public query string and an open redirect.
 *
 * <p>No application start: the rules are pure, and reading them here keeps every case — including
 * the ones that must be refused — in one short file. What the running application actually resolves
 * the derived config keys to is {@link DerivedBrowserHostsTest}'s job.
 */
public class BrowserSsoTest {

  /** The domain, and the WebAuthn origin list the derivation itself would publish for it. */
  private static BrowserSso sso(String domain) {
    return sso(domain, List.of(PlatformDomain.canonicalOrigin(PlatformDomain.stated(domain))));
  }

  private static BrowserSso sso(String domain, List<String> webAuthnOrigins) {
    BrowserSso sso = new BrowserSso();
    sso.config = () -> domain;
    sso.webAuthnOrigins = Optional.of(webAuthnOrigins);
    sso.validate();
    return sso;
  }

  @Test
  public void everyBrowserFacingNameComesOutOfTheOneStatedDomain() {
    // The public installation: this application's own host label, under the platform's own project
    // slug, under the stated domain — the platform's hostname grammar applied to the idp like to
    // anything else, and env-less because the `qits` project is.
    BrowserSso sso = sso("wohlben.eu");
    assertEquals("https://idp.qits.wohlben.eu", sso.canonicalOrigin());
    assertEquals("idp.qits.wohlben.eu", sso.canonicalAuthority());
    // The cookie spans the apex and every host under it, so one login is shared across the estate.
    assertEquals("wohlben.eu", sso.cookieDomain());
    // The relying party is the apex, FLAT — no host label and no project slug. See
    // PlatformDomain.relyingPartyId for why there is no override to pin it across a domain change.
    assertEquals("wohlben.eu", PlatformDomain.relyingPartyId("wohlben.eu"));

    // A stated domain is not case-sensitive and is not required to be tidy.
    assertEquals("https://idp.qits.wohlben.eu", sso(" WOHLBEN.EU ").canonicalOrigin());
  }

  @Test
  public void withNoDomainStatedTheDerivationIsStillTheShippedDeveloperHost() {
    // THE LOCAL DEFAULT MUST NOT MOVE. `localhost` is a secure context over plain http by browser
    // rule, nothing on a developer's machine resolves idp.qits.localhost, and the emulated
    // authenticator in WebAuthnTestHardware hard-hashes `localhost` as its relying party with no way
    // to change it — so a longer local name would take the real ceremony out of the suite.
    BrowserSso sso = sso(PlatformDomain.LOCAL);
    assertEquals("http://localhost:8080", sso.canonicalOrigin());
    assertEquals("localhost", PlatformDomain.relyingPartyId(PlatformDomain.LOCAL));
    assertEquals(WebAuthnTestHardware.ORIGIN, sso.canonicalOrigin());
    // And no cookie parent: a single-label host has none, and a browser refuses Domain=localhost.
    assertNull(sso.cookieDomain());
  }

  /** qits-3523: a login returns, and an SPA code goes, only to a private application host. */
  @Test
  public void onlyTheDoorAndOneLabelUnderItArePrivateApplicationHosts() {
    BrowserSso sso = sso("wohlben.eu");
    for (String host :
        List.of("qits.wohlben.eu", "projects.qits.wohlben.eu", "idp.qits.wohlben.eu",
            "PROJECTS.Qits.wohlben.EU", "publicx.qits.wohlben.eu")) {
      assertTrue(sso.allows(BrowserSso.authority(host)), host);
    }
    assertEquals(
        "https://projects.qits.wohlben.eu/edit",
        sso.returnLocation("projects.qits.wohlben.eu", "/edit"));
  }

  @Test
  public void everyOtherNameFallsBackToTheDoor() {
    BrowserSso sso = sso("wohlben.eu");
    for (String host :
        List.of(
            // The apex and node.<domain> resolve to the node's public address, where qits-public
            // answers with a valid certificate.
            "wohlben.eu",
            "node.wohlben.eu",
            "x.node.wohlben.eu",
            // qits-public itself, however it is spelled.
            "public.qits.wohlben.eu",
            "PUBLIC.Qits.WOHLBEN.eu",
            "x.public.qits.wohlben.eu",
            "a.b.public.qits.wohlben.eu",
            // Deeper names, other projects, environments.
            "projects.dev.qits.wohlben.eu",
            "ci.acme.wohlben.eu",
            "acme.wohlben.eu",
            // A port, a trailing dot, an empty label.
            "projects.qits.wohlben.eu:8443",
            "qits.wohlben.eu:443",
            "projects.qits.wohlben.eu.",
            ".qits.wohlben.eu",
            // Foreign names.
            "qits.wohlben.eu.evil.tld",
            "wohlben.eu.example",
            "evilqits.wohlben.eu",
            "evil.example")) {
      String authority = BrowserSso.authority(host);
      assertFalse(authority != null && sso.allows(authority), host);
      assertEquals("https://qits.wohlben.eu/x", sso.returnLocation(host, "/x"), host);
    }
    assertEquals("https://qits.wohlben.eu/", sso.returnLocation("evil.example", "//evil.example"));
  }

  @Test
  public void thePublicLabelIsTheIngressLibrarysValue() {
    // qits-ingress-core's PlatformHosts.PUBLIC_LABEL; this service's version of the library does
    // not carry the constant yet.
    assertEquals("public", PlatformDomain.PUBLIC_LABEL);
    assertEquals("public.qits.wohlben.eu", PlatformDomain.publicHost("wohlben.eu"));
  }

  @Test
  public void locallyTheCanonicalPortIsRequired() {
    BrowserSso sso = sso("localhost");

    assertEquals("http://localhost:8080/", sso.returnLocation("localhost:8080", "/"));
    assertEquals("http://qits.localhost:8080/", sso.returnLocation("qits.localhost:8080", "/"));
    assertEquals(
        "http://projects.qits.localhost:8080/",
        sso.returnLocation("projects.qits.localhost:8080", "/"));
    for (String host :
        List.of(
            "qits.localhost:9090",
            "qits.localhost",
            "localhost",
            "projects.dev.qits.localhost:8080",
            "public.qits.localhost:8080",
            "node.localhost:8080")) {
      assertEquals("http://localhost:8080/", sso.returnLocation(host, "/"), host);
    }
  }

  @Test
  public void aTargetlessLoginLandsAtTheDoor() {
    // The door, qits.<domain>, serves the landing application. Not the apex: the rule refuses it,
    // and its edge door only redirects onwards.
    BrowserSso sso = sso("wohlben.eu");
    assertEquals("https://qits.wohlben.eu/", sso.returnLocation(null, null));
    assertTrue(sso.allows("qits.wohlben.eu"), "the landing passes the rule itself");
  }

  @Test
  public void aHostOnlyCookieLeavesTheCanonicalOriginAsTheFallback() {
    // The local platform: the cookie is host-only, so there is no parent to land at and the
    // canonical origin remains the fallback, exactly as before.
    BrowserSso sso = sso("localhost");

    assertEquals("http://localhost:8080/", sso.returnLocation(null, null));
    assertEquals("http://localhost:8080/", sso.returnLocation("evil.example", "/"));
  }

  @Test
  public void theProcessRefusesToStartWhenTheDerivationDoesNotCoverTheCanonicalOrigin() {
    // The guard is kept although both sides now come from one value: the canonical origin is a name
    // under the stated domain by construction, so this can only fire when the DOMAIN is wrong —
    // which is exactly when issuing bounces nobody can return from would be worse than not starting.
    assertTrue(sso("wohlben.eu").allows(sso("wohlben.eu").canonicalAuthority()));

    // A domain that is not a domain is refused in its own right, rather than composing an origin
    // out of it.
    assertThrows(IllegalStateException.class, () -> sso(""));
    assertThrows(IllegalStateException.class, () -> sso("   "));
    // And anything a stated value could smuggle into the concatenation — a path, a query, a second
    // authority — surfaces as an origin that is not one.
    assertThrows(IllegalStateException.class, () -> sso("wohlben.eu/steal"));
    assertThrows(IllegalStateException.class, () -> sso("wohlben.eu?x=1"));
    assertThrows(IllegalStateException.class, () -> sso("wohlben.eu/"));
  }

  @Test
  public void theProcessRefusesToStartWhenTheWebAuthnOriginsDoNotNameTheCanonicalOrigin() {
    // THE CROSS-CHECK. webauthn4j compares the origin inside the browser's own clientDataJSON
    // against quarkus.webauthn.origins and against nothing else, so a list that does not name the
    // origin a browser actually loaded fails every ceremony closed — registration and login alike —
    // with no configuration error logged anywhere. Both sides are derived from the same domain now,
    // which is why this should be impossible and why it is worth asserting rather than assuming.
    assertThrows(
        IllegalStateException.class,
        () -> sso("wohlben.eu", List.of("https://idp.dev.qits.wohlben.eu")));
    // The stale spelling this whole change exists to delete, and the empty list, refused alike.
    assertThrows(IllegalStateException.class, () -> sso("wohlben.eu", List.of()));
    assertThrows(
        IllegalStateException.class, () -> sso(PlatformDomain.LOCAL, List.of("http://localhost")));

    // A list that names the origin among others is fine: the check is membership, not identity.
    assertEquals(
        "https://idp.qits.wohlben.eu",
        sso("wohlben.eu", List.of("https://elsewhere.example", "https://idp.qits.wohlben.eu"))
            .canonicalOrigin());
  }
}
