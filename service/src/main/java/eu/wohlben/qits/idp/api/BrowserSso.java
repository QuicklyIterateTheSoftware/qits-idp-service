package eu.wohlben.qits.idp.api;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * The public browser boundary of this installation.
 *
 * <p>The IdP is the only place a WebAuthn ceremony happens.  Environment hosts therefore send a
 * visitor here, and this class is also the final authority on where that visitor may be sent back.
 * Keeping the allow-list beside the cookie domain is intentional: both are installation facts, not
 * values a browser request may choose.
 */
@ApplicationScoped
public class BrowserSso {

  @ConfigMapping(prefix = "qits.idp.browser-sso")
  interface Config {
    /**
     * The platform's domain — the bootstrap's own <code>--domain</code> input, as
     * <code>QITS_DOMAIN</code> — and <b>the only thing this class is told</b>.
     *
     * <p>{@link DerivedBrowserHosts} reads it and writes this key; the default here is the backstop
     * for a config that never ran the factory. Everything else on the browser boundary comes out of
     * {@link PlatformDomain}: the canonical origin, the cookie parent, the WebAuthn relying party
     * and origin list. There is no second key to get wrong, and no key at all that a deployment can
     * leave pointing at an address the estate has since renamed — which is what the three deleted
     * ones did.
     *
     * <p>The return-host rule is <em>derived</em> too: a private application host, {@code
     * qits.<domain>} or {@code <app>.qits.<domain>} (qits-3523). See {@link #allows}.
     */
    @WithDefault(PlatformDomain.LOCAL)
    String domain();
  }

  @Inject Config config;

  /**
   * What quarkus-security-webauthn was actually handed, read back so startup can prove the two
   * agree.
   *
   * <p>{@link DerivedBrowserHosts} composes this key from the same domain as the canonical origin,
   * so a disagreement should be structurally impossible — which is the reason to assert it rather
   * than a reason not to. The failure it guards has no other symptom: webauthn4j checks the origin
   * inside the browser's own {@code clientDataJSON} against this list and nothing else, so a list
   * that does not name the origin a browser actually loaded fails EVERY passkey ceremony closed,
   * registration and login alike, with no configuration error logged anywhere and a page that just
   * says the login failed.
   */
  @Inject
  @ConfigProperty(name = PlatformDomain.WEBAUTHN_ORIGINS)
  Optional<List<String>> webAuthnOrigins;

  private URI canonical;
  /** {@code qits.<domain>}, with the canonical port locally. */
  private String door;
  /** {@code ":8080"} locally, empty on a public installation. */
  private String port;
  private String cookieDomain;
  private String landing;

  @PostConstruct
  void validate() {
    String stated = PlatformDomain.stated(config.domain());
    if (stated.isEmpty()) {
      throw new IllegalStateException(
          "qits.idp.browser-sso.domain must be the platform's domain, as QITS_DOMAIN states it");
    }
    // Everything a browser sees, composed from that one value. Nothing below is configuration.
    canonical = URI.create(PlatformDomain.canonicalOrigin(stated));
    if (!("http".equals(canonical.getScheme()) || "https".equals(canonical.getScheme()))
            || canonical.getHost() == null
            || canonical.getRawQuery() != null
            || canonical.getRawFragment() != null
            || !"".equals(canonical.getPath())) {
      // Unreachable for a domain that is a domain, which is what it is really checking: the
      // derivation is a concatenation, so anything a stated domain can smuggle into it — a slash, a
      // query, userinfo — surfaces here as an origin that is not one.
      throw new IllegalStateException(
          "qits.idp.browser-sso.domain must be a bare domain: the origin derived from it, "
              + canonical
              + ", is not an http(s) origin with no path, query, or fragment");
    }
    // The return-host rule, derived from the stated domain and nothing else. The port belongs to
    // an authority, so a canonical origin that carries one (locally) lends it to the door.
    port = canonical.getPort() >= 0 ? ":" + canonical.getPort() : "";
    String domainAuthority = authority(stated + port);
    if (domainAuthority == null || stated.indexOf(':') >= 0) {
      throw new IllegalStateException(
          "qits.idp.browser-sso.domain must be the platform's domain, as QITS_DOMAIN states it");
    }
    String bareDomain = domainAuthority.substring(0, domainAuthority.length() - port.length());
    door = PlatformDomain.PROJECT + "." + bareDomain;
    String canonicalAuthority = authority(canonical.getAuthority());
    // Cannot fail on a well-formed pair — the canonical origin is a name under the platform's own
    // domain — so it firing means the domain or the derivation is wrong, which is precisely when
    // starting anyway would be worse than not starting at all.
    if (canonicalAuthority == null || !allows(canonicalAuthority)) {
      throw new IllegalStateException(
          "the allow-list derived from qits.idp.browser-sso.domain must include the canonical"
              + " origin's authority");
    }
    // The two sides of the passkey ceremony have to name the same origin, and nothing else checks
    // it. See the field's comment for what a mismatch costs; with both sides derived from `stated`
    // this can only fire if something outranked the derived source, which is when refusing to start
    // is the cheap outcome.
    List<String> origins = webAuthnOrigins.orElse(List.of());
    if (!origins.contains(canonicalOrigin())) {
      throw new IllegalStateException(
          PlatformDomain.WEBAUTHN_ORIGINS
              + " must name the canonical origin "
              + canonicalOrigin()
              + " derived from qits.idp.browser-sso.domain, and is "
              + origins);
    }
    cookieDomain = domain(PlatformDomain.cookieDomain(stated));
    // Where a visitor with no valid destination lands: the door, qits.<domain>, which serves the
    // landing application (qits-3523). Not the apex: the apex is no private application host, and
    // its edge door only redirects onwards. Locally the canonical origin, where everything runs.
    landing = port.isEmpty() && allows(door) ? door : canonicalAuthority;
  }

  /**
   * The parent domain derived from the stated one, or {@code null} for a host-only cookie. See
   * {@link PlatformDomain#cookieDomain(String)}.
   */
  String cookieDomain() {
    return cookieDomain;
  }

  /** Whether this is a local installation (no domain stated): host-only cookies, plain http. */
  boolean local() {
    return cookieDomain == null;
  }

  /**
   * The origin a browser actually reaches this idp on — scheme and authority, no trailing slash.
   *
   * <p><b>Not the issuer.</b> The issuer ({@code Issuer#url()}, {@code https://idp.qits.<domain>})
   * is an identifier that tokens carry and nothing dials; on a public installation it happens to
   * spell the same origin, locally it does not ({@code http://localhost:8080} here). Anything a
   * person's browser is sent to — the sign-in bounce, and the CLI code page a {@code redirect_uri}
   * may name — is built from this. Neither is taken from the request, which is the property that
   * matters: both are derived from the stated domain ({@link
   * PlatformDomain#canonicalOrigin(String)}), and a browser's {@code Host} header reaches neither.
   */
  String canonicalOrigin() {
    return canonical.getScheme() + "://" + canonicalAuthority();
  }

  /** The canonical origin's authority — validated at startup to be on the allow-list. */
  String canonicalAuthority() {
    return authority(canonical.getAuthority());
  }

  /** A safe, absolute destination. A missing or refused host lands at the platform's front door. */
  String returnLocation(String requestedHost, String requestedPath) {
    String host = authority(requestedHost);
    if (host == null || !allows(host)) {
      host = landing;
    }
    return canonical.getScheme() + "://" + host + path(requestedPath);
  }

  /**
   * Whether this authority is a PRIVATE APPLICATION HOST, the only kind a login may return to or an
   * SPA authorization code may be sent to (qits-3523).
   *
   * <p>Exactly {@code qits.<domain>} (the door) or {@code <app>.qits.<domain>} with one label that
   * is not {@link PlatformDomain#PUBLIC_LABEL}. Nothing else under the domain: not the apex, not
   * {@code node.<domain>}, not a deeper name, not another project. The apex and {@code node} resolve
   * to the node's public address, where qits-public answers with a valid certificate, so admitting
   * them sent codes to a public claimant. The authority is compared as {@link #authority} gives it
   * (lower case, userinfo refused); a trailing dot or a port does not match. Locally the canonical
   * port is required and the canonical authority, {@code localhost:8080}, is admitted too.
   */
  boolean allows(String authority) {
    if (authority == null) {
      return false;
    }
    if (!port.isEmpty() && authority.equals(canonicalAuthority())) {
      return true;
    }
    if (!authority.endsWith(port)) {
      return false;
    }
    String host = authority.substring(0, authority.length() - port.length());
    if (host.indexOf(':') >= 0 || host.indexOf('[') >= 0) {
      return false;
    }
    if (host.equals(door)) {
      return true;
    }
    if (!host.endsWith("." + door)) {
      return false;
    }
    String app = host.substring(0, host.length() - door.length() - 1);
    return !app.equals(PlatformDomain.PUBLIC_LABEL)
        && app.matches("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
  }

  static String path(String raw) {
    if (raw == null || raw.isBlank()) {
      return "/";
    }
    for (int i = 0; i < raw.length(); i++) {
      char character = raw.charAt(i);
      if (character < 0x20 || character == 0x7f) {
        return "/";
      }
    }
    return raw.startsWith("/") && !raw.startsWith("//") && !raw.startsWith("/\\")
        ? raw
        : "/";
  }

  /** A lower-case host with an optional non-default port, or null when it is not an authority. */
  static String authority(String raw) {
    if (raw == null || raw.isBlank() || raw.indexOf('/') >= 0 || raw.indexOf('\\') >= 0) {
      return null;
    }
    try {
      URI parsed = URI.create("https://" + raw.strip());
      if (parsed.getHost() == null
          || parsed.getUserInfo() != null
          || parsed.getPath().length() != 0
          || parsed.getRawQuery() != null
          || parsed.getRawFragment() != null) {
        return null;
      }
      String host = parsed.getHost().toLowerCase(Locale.ROOT);
      return parsed.getPort() < 0 ? host : host + ":" + parsed.getPort();
    } catch (IllegalArgumentException invalid) {
      return null;
    }
  }

  private static String domain(String raw) {
    if (raw == null || raw.isBlank()) {
      return null;
    }
    String value = raw.strip().toLowerCase(Locale.ROOT);
    if (!value.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")) {
      throw new IllegalStateException(
          "the cookie parent domain derived from qits.idp.browser-sso.domain must be a parent DNS"
              + " domain, or absent for host-only");
    }
    return value;
  }
}
