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
 * design, so nothing else checks where a write comes from.
 *
 * <p>It decides by credential, never by path: a path test can disagree with the router ({@code ;}
 * parameters, {@code //}, case, a trailing slash). Every POST, PUT, PATCH or DELETE the
 * application receives, on any path:
 *
 * <ul>
 *   <li><b>With the session or device cookie</b> (in any spelling): passes only when the page that
 *       sent it, {@code Origin} or else the origin of {@code Referer}, is a private application
 *       host ({@link BrowserSso#allows}). With neither header it is refused.
 *   <li><b>Without such a cookie, with {@code Authorization}</b> (a bearer or Basic caller: the
 *       CLI, services, the bootstrap): passes.
 *   <li><b>Without either</b> (the login endpoints, {@code /idp/token} with a code and verifier or
 *       client credentials in the body, the CLI's {@code qits users register}): passes when there
 *       is no page header at all, because a browser sends {@code Origin} on every such request;
 *       otherwise the page must be a private application host or a loopback page ({@code ng
 *       serve} spends its code at {@code /idp/token}). This stops login CSRF from any other page.
 * </ul>
 *
 * <p>A page header that cannot be read ({@code Origin: null}, a broken {@code Referer}) is no
 * allowed page, so it is refused: fail closed. GET, HEAD and OPTIONS pass (health, metrics,
 * {@code /idp/authorize}, the CORS preflight).
 *
 * <p>CORS answers only private application hosts and loopback pages: any other {@code Origin} is
 * removed from the request before the library's CORS sees it, so the public host, the apex and
 * {@code node.<domain>} get no CORS headers.
 */
@ApplicationScoped
public class BrowserOriginGate {

  private static final Logger LOG = Logger.getLogger(BrowserOriginGate.class);

  /** Before the library's ingress route (-1500), which answers CORS. */
  static final int ORDER = -1600;

  private static final Set<HttpMethod> SAFE =
      Set.of(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS);

  @Inject BrowserSso browserSso;

  void install(@Observes Router router) {
    router.route().order(ORDER).handler(this::handle);
  }

  void handle(RoutingContext ctx) {
    var request = ctx.request();
    String origin = request.getHeader("Origin");
    if (!SAFE.contains(request.method()) && !mayWrite(ctx)) {
      LOG.infof(
          "refused a write from another page: %s %s, Origin %s",
          request.method(), request.path(), origin == null ? "none" : "given");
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
    if (!browserCookie && authorization != null && !authorization.isBlank()) {
      return true;
    }
    String page = headers.get("Origin");
    if (page == null) {
      page = refererOrigin(headers.get("Referer"));
    }
    if (page == null) {
      return !browserCookie;
    }
    return allowedPage(page) || (!browserCookie && loopback(page));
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
        return "invalid:";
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
    return origin != null && origin.matches("http://(localhost|127\\.0\\.0\\.1)(:[0-9]{1,5})?");
  }
}
