package eu.wohlben.qits.idp.api;

import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;

/**
 * This request's session cookie, read once by {@link SessionCookie#read}, the one reader (tenth
 * review). Endpoints take the value from here and never through {@code @CookieParam}, which splits
 * on {@code ,} as well as {@code ;} and keeps the last value, so a planted second cookie would win.
 */
@RequestScoped
public class BrowserSession {

  @Inject CurrentVertxRequest current;

  /** The session cookie's value, or null when there is none, or more than one. */
  public String token() {
    if (current.getCurrent() == null) {
      return null;
    }
    return SessionCookie.read(current.getCurrent().request().headers().getAll("Cookie"));
  }
}
