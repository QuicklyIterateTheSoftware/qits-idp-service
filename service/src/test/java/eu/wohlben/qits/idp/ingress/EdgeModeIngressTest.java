package eu.wohlben.qits.idp.ingress;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkus.test.junit.QuarkusTest;
import org.eclipse.microprofile.config.ConfigProvider;
import org.junit.jupiter.api.Test;

/**
 * Without {@code tls: wildcard} idp runs exactly as before qits-ingress-core: plain HTTP only, no
 * TLS port, no CORS of its own (the edge adds it), no 421. The edge does all of that in front of it.
 */
@QuarkusTest
class EdgeModeIngressTest {

  @Test
  void nothingOfDirectIngressIsOn() {
    var config = ConfigProvider.getConfig();
    assertFalse(config.getValue("qits.ingress.auth.enabled", Boolean.class));
    assertFalse(config.getValue("qits.ingress.cors.enabled", Boolean.class));
    assertTrue(config.getOptionalValue("quarkus.http.tls-configuration-name", String.class).isEmpty());
    assertTrue(config.getOptionalValue("qits.ingress.hosts", String.class).isEmpty());
  }

  @Test
  void theSurfaceAnswersAsBefore() {
    IdpSurface.answersAsBehindTheEdge(() -> given());
  }

  @Test
  void idpWritesNoCorsHeaderOfItsOwn() {
    given()
        .header("Origin", "https://qits.wohlben.eu")
        .get("/idp/.well-known/openid-configuration")
        .then()
        .statusCode(200)
        .header("Access-Control-Allow-Origin", nullValue());
  }
}
