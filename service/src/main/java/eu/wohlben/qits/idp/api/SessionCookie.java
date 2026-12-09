package eu.wohlben.qits.idp.api;

import io.vertx.ext.web.RoutingContext;
import java.time.Duration;
import java.util.List;
import java.util.Locale;

/**
 * The {@code qits-session} cookie: its name, its attributes, and the two lines this service ever
 * sends.
 *
 * <p><b>The header is built by hand rather than through {@code NewCookie}.</b> Every attribute here
 * is a decision somebody has to be able to read off one line, and the JAX-RS builder adds its own
 * ({@code Version=1}) and hides the rest behind a fluent API. What goes on the wire is:
 *
 * <pre>qits-session=&lt;value&gt;; Path=/; Domain=wohlben.eu; Max-Age=43200; HttpOnly; SameSite=Lax</pre>
 *
 * <p>with {@code ; Secure} appended over https. Attribute by attribute:
 *
 * <ul>
 *   <li><b>HttpOnly</b> — no script reads it. The value is a bearer credential for the whole
 *       platform; a cross-site scripting bug on any page under this host would otherwise hand it
 *       over.
 *   <li><b>Path=/</b> — the cookie is not for the idp, it is for the edge, which introspects it on
 *       requests to every other segment. Scoping it to {@code /idp} would mean it never reaches the
 *       gate it exists for.
 *   <li><b>SameSite=Lax</b> — the cookie stays off cross-site POSTs, which is most of the CSRF
 *       answer; the rest is that every state-changing route here takes a JSON body, and a
 *       cross-site form cannot send one. Lax rather than Strict so that following a link into the
 *       platform from anywhere else still arrives logged in.
 *   <li><b>Secure, conditionally</b> — set when the request is https or a proxy says it was.
 *       Unconditionally would break the developer host outright: {@code http://localhost:8080} is
 *       a secure context by browser rule, which is what makes passkeys work there with no TLS, but
 *       it is still plain http and a {@code Secure} cookie would simply never be stored.
 *   <li><b>Domain, only when configured</b> — a public installation's session belongs to its
 *       parent domain, so its browser-facing environment hosts share one login. The edge removes
 *       it before proxying to machine vhosts. Local development leaves it blank and therefore
 *       host-only, because {@code localhost} has no parent domain to share.
 *   <li><b>Max-Age</b> — the session's TTL, from the same value that stamps the row's deadline, so
 *       a browser never holds a cookie the store has already stopped honouring.
 * </ul>
 */
public final class SessionCookie {

  /** The cookie's name. The edge reads it by this spelling; so does every test here. */
  public static final String NAME = "qits-session";

  private static final String FORWARDED_PROTO = "X-Forwarded-Proto";

  private SessionCookie() {}

  /** The {@code Set-Cookie} line that opens a session. */
  public static String set(String value, Duration ttl, boolean secure) {
    return set(value, ttl, secure, null);
  }

  /** The opening line, optionally scoped to one parent DNS domain. */
  public static String set(String value, Duration ttl, boolean secure, String domain) {
    return line(value, ttl.toSeconds(), secure, domain);
  }

  /**
   * The {@code Set-Cookie} line that ends one: the same attributes, an empty value and {@code
   * Max-Age=0}. <b>The attributes have to match</b> — a browser replaces a cookie only when name,
   * path and domain agree, so a clearing line that forgot {@code Path=/} would leave the old cookie
   * in place beside a new empty one.
   */
  public static String clear(boolean secure) {
    return clear(secure, null);
  }

  /** The clearing line uses the same domain as the opening line, or browsers retain the cookie. */
  public static String clear(boolean secure, String domain) {
    return line("", 0, secure, domain);
  }

  /**
   * The one reader of the session cookie (tenth review): the session value in these raw {@code
   * Cookie} lines, or null. When the name appears more than once, in any spelling a lenient reader
   * would also take for it (after a {@code ,}, after whitespace, in another case, in a second
   * {@code Cookie} line), there is no session: a host under the domain can plant a second cookie
   * with a longer {@code Path}, which browsers send first, and a framework reader that takes the
   * first or the last value would act on it. A single clean pair {@code qits-session=value} (value
   * optionally quoted, cookie-octets only) is the session; anything else is none. The same rule as
   * qits-ingress-core's {@code Sessions.cookieValue} and the Go {@code auth} package.
   */
  public static String read(List<String> lines) {
    if (lines == null) {
      return null;
    }
    int seen = 0;
    String value = null;
    for (String line : lines) {
      if (line == null) {
        continue;
      }
      if (mentions(line)) {
        seen += count(line);
      }
      for (String pair : line.split(";", -1)) {
        String p = pair.startsWith(" ") ? pair.substring(1) : pair;
        if (p.startsWith(NAME + "=")) {
          value = p.substring(NAME.length() + 1);
        }
      }
    }
    if (seen != 1 || value == null) {
      return null;
    }
    if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
      value = value.substring(1, value.length() - 1);
    }
    if (value.isEmpty()) {
      return null;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c <= 0x20 || c >= 0x7f || c == '"' || c == ',' || c == ';' || c == '\\') {
        return null;
      }
    }
    return value;
  }

  /** Whether these {@code Cookie} lines name the session cookie at all, in any spelling. */
  public static boolean present(List<String> lines) {
    if (lines == null) {
      return false;
    }
    for (String line : lines) {
      if (line != null && count(line) > 0) {
        return true;
      }
    }
    return false;
  }

  private static boolean mentions(String line) {
    return line.toLowerCase(Locale.ROOT).contains(NAME);
  }

  /** How many times the name starts a {@code name=} in this line, case and spacing ignored. */
  private static int count(String line) {
    String l = line.toLowerCase(Locale.ROOT);
    int seen = 0;
    for (int at = l.indexOf(NAME); at >= 0; at = l.indexOf(NAME, at + NAME.length())) {
      if (at > 0 && " \t;,\"".indexOf(l.charAt(at - 1)) < 0) {
        continue;
      }
      int k = at + NAME.length();
      while (k < l.length() && (l.charAt(k) == ' ' || l.charAt(k) == '\t')) {
        k++;
      }
      if (k < l.length() && l.charAt(k) == '=') {
        seen++;
      }
    }
    return seen;
  }

  /**
   * Whether this request arrived over https.
   *
   * <p>Two sources, because the platform has two shapes: a direct TLS connection, and — the usual
   * one — a request the edge terminated TLS for and forwarded over plain http on qits-net. The
   * header is trusted for the same reason the rest of the identity contract is: qits-net is the
   * trusted plane, and a caller that could set {@code X-Forwarded-Proto} here is already inside it.
   * Getting it wrong costs a missing {@code Secure} flag, never a session.
   */
  public static boolean isSecure(RoutingContext ctx) {
    if (ctx == null) {
      return false;
    }
    if (ctx.request().isSSL()) {
      return true;
    }
    String forwarded = ctx.request().getHeader(FORWARDED_PROTO);
    // A proxy chain may forward a list; the first entry is the client's own hop.
    if (forwarded == null) {
      return false;
    }
    String first = forwarded.split(",")[0].trim().toLowerCase(Locale.ROOT);
    return "https".equals(first);
  }

  private static String line(String value, long maxAgeSeconds, boolean secure, String domain) {
    StringBuilder cookie = new StringBuilder(NAME).append('=').append(value);
    cookie.append("; Path=/");
    if (domain != null && !domain.isBlank()) {
      cookie.append("; Domain=").append(domain);
    }
    cookie.append("; Max-Age=").append(maxAgeSeconds);
    cookie.append("; HttpOnly");
    cookie.append("; SameSite=Lax");
    if (secure) {
      cookie.append("; Secure");
    }
    return cookie.toString();
  }
}
