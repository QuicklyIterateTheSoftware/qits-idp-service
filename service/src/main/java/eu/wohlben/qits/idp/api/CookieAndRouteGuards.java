package eu.wohlben.qits.idp.api;

import io.vertx.core.http.HttpHeaders;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

/**
 * Two routes before every other (qits-3523, eleventh review).
 *
 * <ol>
 *   <li><b>The old device cookie is cleared on sight.</b> On a public installation the device
 *       cookie is {@code __Host-qits-device} ({@link DeviceCookie}); a browser that still sends
 *       {@code qits-device} gets a clearing line for it, host-only on its old path. It is never
 *       read.
 *   <li><b>Quarkus' built-in WebAuthn routes answer 404.</b> The extension registers {@code
 *       /idp/q/webauthn/*} (a challenge cookie, a logout redirect, a script) and {@code
 *       /.well-known/webauthn} even with its login and registration endpoints off. Nothing uses
 *       them: the passkey ceremonies are {@code /idp/api/auth/*}, which call the extension in
 *       process.
 * </ol>
 */
@ApplicationScoped
public class CookieAndRouteGuards {

  /** Before the origin gate (-1600). */
  static final int ORDER = -1700;

  @Inject BrowserSso browserSso;

  void install(@Observes Router router) {
    router.route("/idp/q/webauthn").order(ORDER).handler(CookieAndRouteGuards::notFound);
    router.route("/idp/q/webauthn/*").order(ORDER).handler(CookieAndRouteGuards::notFound);
    router.route("/.well-known/webauthn").order(ORDER).handler(CookieAndRouteGuards::notFound);
    router.route().order(ORDER).handler(this::legacyDevice);
  }

  private static void notFound(RoutingContext ctx) {
    ctx.response().setStatusCode(404).putHeader("Cache-Control", "no-store").end();
  }

  void legacyDevice(RoutingContext ctx) {
    if (DeviceCookie.legacy(ctx.request().headers().getAll(HttpHeaders.COOKIE), browserSso.local())) {
      boolean secure = SessionCookie.isSecure(ctx);
      ctx.addHeadersEndHandler(
          ignored ->
              ctx.response().headers().add(HttpHeaders.SET_COOKIE, DeviceCookie.clearLegacy(secure)));
    }
    ctx.next();
  }
}
