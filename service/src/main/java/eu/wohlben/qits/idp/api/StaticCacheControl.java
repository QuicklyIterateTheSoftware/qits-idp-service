package eu.wohlben.qits.idp.api;

import io.quarkus.vertx.http.runtime.filters.Filters;
import io.vertx.core.http.HttpHeaders;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The client's files leave this process with the cache header a browser gets today through the
 * edge (qits-3498). Quarkus puts {@code Cache-Control: public, immutable, max-age=86400} on every
 * static resource, and Quinoa serves the client as static resources. That is right only for a file
 * whose name changes with its content. On {@code index.html} it makes a browser keep the old page,
 * which names the old bundles, for a day after a release.
 *
 * <p>The edge has corrected this so far ({@code EdgeCacheControl} in qits-edge-service). Once
 * browsers reach idp on its own port (qits-3289, {@code ingress: direct}), nothing sits between, so
 * idp applies the same rule itself, with the same two tests:
 *
 * <ul>
 *   <li>only the untouched Quarkus default is rewritten. A header a route chose, such as the
 *       OIDC and API answers, is left as it is;
 *   <li>a path whose file name carries an Angular content hash ({@code main-4RS6EA47.js}) keeps
 *       {@code immutable}; every other path gets {@code no-cache}, which still allows a 304.
 * </ul>
 *
 * <p>The path checked is the one the browser asked for, as the edge does, so a deep link such as
 * {@code /idp/login} that the SPA fallback answers with {@code index.html} is {@code no-cache} too.
 */
@ApplicationScoped
public class StaticCacheControl {

  /** Exactly what Quarkus puts on a static resource when nobody set anything. */
  static final String STATIC_DEFAULT = "public, immutable, max-age=86400";

  /** What replaces it: cacheable, but never used without asking the server first. */
  static final String REVALIDATE = "no-cache";

  /**
   * Angular's content-hashed file name: a final {@code -} segment of eight uppercase letters and
   * digits, at least one a digit, before the extension. The same pattern as the edge's.
   */
  private static final Pattern CONTENT_HASHED =
      Pattern.compile(".*-(?=[A-Z0-9]*[0-9])[A-Z0-9]{8}\\.[A-Za-z0-9]+$");

  /** Runs before every route; it only adds a hook that reads the header as the answer leaves. */
  void register(@Observes Filters filters) {
    filters.register(StaticCacheControl::onRequest, 100);
  }

  private static void onRequest(RoutingContext context) {
    String asked = context.request().path();
    context.addHeadersEndHandler(
        ignored -> {
          var headers = context.response().headers();
          if (isStaticDefault(headers.get(HttpHeaders.CACHE_CONTROL)) && !isContentHashed(asked)) {
            headers.set(HttpHeaders.CACHE_CONTROL, REVALIDATE);
          }
        });
    context.next();
  }

  static boolean isStaticDefault(String cacheControl) {
    return cacheControl != null
        && cacheControl.trim().toLowerCase(Locale.ROOT).equals(STATIC_DEFAULT);
  }

  static boolean isContentHashed(String path) {
    return path != null && CONTENT_HASHED.matcher(path).matches();
  }
}
