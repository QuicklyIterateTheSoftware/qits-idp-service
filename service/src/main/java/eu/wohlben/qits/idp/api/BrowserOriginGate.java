package eu.wohlben.qits.idp.api;

import io.vertx.core.http.HttpMethod;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.jboss.logging.Logger;

/**
 * The idp's own origin check (qits-3523, tenth review). The library's ingress gate is off here by
 * design, so nothing else checks where a cookie-carrying write comes from.
 *
 * <ol>
 *   <li><b>Unsafe writes from a browser come from a private application host.</b> A POST, PUT,
 *       PATCH or DELETE under {@code /idp/api/} is refused with 403 unless the page that sent it,
 *       {@code Origin} or else the origin of {@code Referer}, is one {@link BrowserSso#allows}.
 *       With neither header it is refused when the request carries the session or device cookie
 *       (in any spelling) and passes otherwise: a script or the CLI sends no cookie. A request
 *       with {@code Authorization} and no browser cookie is a bearer or basic caller and passes
 *       untouched. This covers the login endpoints too (login CSRF): only the idp's own page calls
 *       them.
 *   <li><b>CORS answers only private application hosts and loopback pages.</b> Any other {@code
 *       Origin} is removed from the request before the library's CORS sees it, so the public host,
 *       the apex and {@code node.<domain>} get no CORS headers.
 * </ol>
 */
@ApplicationScoped
public class BrowserOriginGate {

  private static final Logger LOG = Logger.getLogger(BrowserOriginGate.class);

  /** Before the library's ingress route (-1500), which answers CORS. */
  static final int ORDER = -1600;

  private static final String IDP = "/idp/";

  private static final String API = "/idp/api/";

  private static final Set<HttpMethod> UNSAFE =
      Set.of(HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE);

  @Inject BrowserSso browserSso;

  void install(@Observes Router router) {
    router.route().order(ORDER).handler(this::handle);
  }

  void handle(RoutingContext ctx) {
    String path = ctx.normalizedPath();
    if (path == null || !path.startsWith(IDP)) {
      ctx.next();
      return;
    }
    var request = ctx.request();
    String origin = request.getHeader("Origin");
    if (UNSAFE.contains(request.method()) && path.startsWith(API) && !mayWrite(ctx)) {
      LOG.infof(
          "refused a browser write from another page: %s %s, Origin %s",
          request.method(), path, origin == null ? "none" : "given");
      ctx.response()
          .setStatusCode(403)
          .putHeader("Content-Type", "application/json")
          .putHeader("Cache-Control", "no-store")
          .end(
              "{\"error\":\"access_denied\",\"error_description\":\"this request must come from a"
                  + " page of the platform\"}");
      return;
    }
    if (origin != null && !allowedPage(origin) && !loopback(origin)) {
      request.headers().remove("Origin");
    }
    ctx.next();
  }

  private boolean mayWrite(RoutingContext ctx) {
    var headers = ctx.request().headers();
    List<String> cookies = headers.getAll("Cookie");
    boolean browserCookie = SessionCookie.present(cookies) || deviceCookie(cookies);
    String authorization = headers.get("Authorization");
    if (authorization != null && !authorization.isBlank() && !browserCookie) {
      return true;
    }
    String page = headers.get("Origin");
    if (page == null) {
      page = refererOrigin(headers.get("Referer"));
    }
    if (page == null) {
      return !browserCookie;
    }
    return allowedPage(page);
  }

  /** Whether {@code origin} is exactly {@code scheme://authority} of a private application host. */
  boolean allowedPage(String origin) {
    String scheme = URI.create(browserSso.canonicalOrigin()).getScheme() + "://";
    if (origin.length() <= scheme.length()
        || !origin.regionMatches(true, 0, scheme, 0, scheme.length())) {
      return false;
    }
    String rest = origin.substring(scheme.length());
    if (rest.chars().anyMatch(c -> "/?#@\\%[] \t".indexOf(c) >= 0)) {
      return false;
    }
    String authority = BrowserSso.authority(rest);
    return authority != null
        && authority.equals(rest.toLowerCase(Locale.ROOT))
        && browserSso.allows(authority);
  }

  private static String refererOrigin(String referer) {
    if (referer == null || referer.isBlank()) {
      return null;
    }
    try {
      URI uri = new URI(referer.strip());
      if (uri.getScheme() == null || uri.getRawAuthority() == null) {
        return null;
      }
      return uri.getScheme() + "://" + uri.getRawAuthority();
    } catch (Exception bad) {
      return "invalid:";
    }
  }

  private static boolean deviceCookie(List<String> lines) {
    for (String line : lines) {
      if (line != null && line.toLowerCase(Locale.ROOT).contains(DeviceCookie.NAME)) {
        return true;
      }
    }
    return false;
  }

  /** {@code http://localhost[:port]} or {@code http://127.0.0.1[:port]}: a dev SPA, bearer only. */
  static boolean loopback(String origin) {
    return origin.matches("http://(localhost|127\\.0\\.0\\.1)(:[0-9]{1,5})?");
  }
}
