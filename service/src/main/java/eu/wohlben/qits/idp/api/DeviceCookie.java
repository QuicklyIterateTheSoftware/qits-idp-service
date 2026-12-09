package eu.wohlben.qits.idp.api;

import java.time.Duration;
import java.util.List;

/**
 * The remembered-browser cookie (qits-1944): a rotating credential, which {@code POST
 * /idp/api/auth/resume} spends for a fresh {@link SessionCookie}. Built by hand for the reason
 * {@link SessionCookie} gives. On a public installation what goes on the wire is:
 *
 * <pre>__Host-qits-device=&lt;value&gt;; Path=/; Max-Age=7776000; HttpOnly; SameSite=Lax; Secure</pre>
 *
 * <p><b>Why {@code __Host-} (qits-3523, eleventh review).</b> A sibling host under the domain could
 * plant {@code qits-device=<its own secret>; Domain=<domain>; Path=/idp/api/auth}; the landing
 * app's automatic resume then spent the attacker's device and signed the victim in as the
 * attacker. A browser stores a {@code __Host-} cookie only when it is {@code Secure}, has {@code
 * Path=/} and has no {@code Domain}, so only the idp's own host can set it, and no sibling can plant
 * one. That is what this relies on: the browser's cookie prefix rule (RFC 6265bis, every current
 * browser). The cookie is still read only through {@link StrictCookie}: two values, in any
 * spelling, are no device.
 *
 * <p><b>The old name, {@code qits-device}, is never read again.</b> It is cleared on sight
 * (host-only, on its old {@code Path=/idp/api/auth}); remembered browsers sign in once more.
 *
 * <p><b>Locally</b> ({@code http://localhost}, no domain) the plain name stays: a {@code __Host-}
 * cookie must be {@code Secure}, and plain http cannot store one. A host-only cookie on localhost
 * has no sibling to plant it.
 *
 * <p>HttpOnly and SameSite=Lax for the session cookie's reasons. Max-Age is the time left until the
 * device's fixed deadline.
 */
public final class DeviceCookie {

  /** The name on a public installation. */
  public static final String NAME = "__Host-qits-device";

  /** The name before qits-3523, and the name locally. */
  public static final String LEGACY_NAME = "qits-device";

  /** The old path, where a browser still holds a cookie of the old name. */
  public static final String LEGACY_PATH = "/idp/api/auth";

  private DeviceCookie() {}

  /** The name for this installation. */
  public static String name(boolean local) {
    return local ? LEGACY_NAME : NAME;
  }

  /** The device secret in these {@code Cookie} lines, or null: none, or more than one. */
  public static String read(List<String> lines, boolean local) {
    return StrictCookie.value(lines, name(local));
  }

  /** Whether these lines carry this installation's device cookie more than once. */
  public static boolean duplicated(List<String> lines, boolean local) {
    return StrictCookie.count(lines, name(local)) > 1;
  }

  /** Whether these lines name a device cookie at all, new or old, in any spelling. */
  public static boolean present(List<String> lines) {
    return StrictCookie.count(lines, NAME) > 0 || StrictCookie.count(lines, LEGACY_NAME) > 0;
  }

  /** Whether a public installation received a cookie of the old name, to be cleared. */
  public static boolean legacy(List<String> lines, boolean local) {
    return !local && StrictCookie.count(lines, LEGACY_NAME) > 0;
  }

  /** The {@code Set-Cookie} line that remembers a device, or rotates its secret. */
  public static String set(String value, Duration ttl, boolean secure, boolean local) {
    return line(value, Math.max(0, ttl.toSeconds()), secure, local);
  }

  /** The line that forgets this installation's device cookie. */
  public static String clear(boolean secure, boolean local) {
    return line("", 0, secure, local);
  }

  /** The line that deletes a cookie of the old name: host-only, its old path. */
  public static String clearLegacy(boolean secure) {
    return LEGACY_NAME + "=; Path=" + LEGACY_PATH + "; Max-Age=0; HttpOnly; SameSite=Lax"
        + (secure ? "; Secure" : "");
  }

  private static String line(String value, long maxAgeSeconds, boolean secure, boolean local) {
    StringBuilder cookie = new StringBuilder(name(local)).append('=').append(value);
    cookie.append("; Path=").append(local ? LEGACY_PATH : "/");
    cookie.append("; Max-Age=").append(maxAgeSeconds);
    cookie.append("; HttpOnly");
    cookie.append("; SameSite=Lax");
    if (secure || !local) {
      cookie.append("; Secure");
    }
    return cookie.toString();
  }
}
