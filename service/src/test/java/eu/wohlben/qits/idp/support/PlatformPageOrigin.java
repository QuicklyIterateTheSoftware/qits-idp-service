package eu.wohlben.qits.idp.support;

import io.quarkus.test.junit.callback.QuarkusTestBeforeEachCallback;
import io.quarkus.test.junit.callback.QuarkusTestMethodContext;
import io.restassured.RestAssured;
import io.restassured.filter.Filter;
import io.restassured.filter.FilterContext;
import io.restassured.response.Response;
import io.restassured.specification.FilterableRequestSpecification;
import io.restassured.specification.FilterableResponseSpecification;

/**
 * Every request the suite sends without an {@code Origin} gets the idp's own page, {@code
 * http://localhost:8080} (the canonical origin with no domain stated), the way a browser's write
 * does (qits-3523). {@code BrowserOriginGate} refuses a cookie-carrying write without one. A test
 * that sets its own {@code Origin} keeps it; a test of the gate itself calls {@link #without}.
 */
public class PlatformPageOrigin implements QuarkusTestBeforeEachCallback {

  /** The page origin the suite's requests carry. */
  public static final String ORIGIN = "http://localhost:8080";

  private static volatile boolean on = true;

  private static final Filter FILTER =
      new Filter() {
        @Override
        public Response filter(
            FilterableRequestSpecification request,
            FilterableResponseSpecification response,
            FilterContext context) {
          if (on && !request.getHeaders().hasHeaderWithName("Origin")) {
            request.header("Origin", ORIGIN);
          }
          return context.next(request, response);
        }
      };

  @Override
  public void beforeEach(QuarkusTestMethodContext context) {
    on = true;
    synchronized (PlatformPageOrigin.class) {
      if (!RestAssured.filters().contains(FILTER)) {
        RestAssured.filters(FILTER);
      }
    }
  }

  /** For a test that sends its own Origin and Referer, or none: no default for this test. */
  public static void without() {
    on = false;
  }
}
