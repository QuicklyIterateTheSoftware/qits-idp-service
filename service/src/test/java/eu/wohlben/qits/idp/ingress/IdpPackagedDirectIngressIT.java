package eu.wohlben.qits.idp.ingress;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;

import eu.wohlben.qits.idp.testdb.EmbeddedPg;
import io.quarkus.test.junit.QuarkusIntegrationTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.http.ContentType;
import io.restassured.specification.RequestSpecification;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The packaged idp with {@code tls: wildcard} (qits-3260): the login page, which only the packaged
 * artifact serves (Quinoa is off in {@code @QuarkusTest}), and the rest of the surface answer on the
 * plain port and on the TLS port as they did behind the edge. Run with {@code -DskipITs=false} and
 * the client submodule; like IdpPackagedSurfaceIT it needs the client built.
 */
@QuarkusIntegrationTest
@TestProfile(IdpPackagedDirectIngressIT.PackagedDirect.class)
public class IdpPackagedDirectIngressIT {

  private static final String BASE_HREF = "<base href=\"/idp/\">";

  /** A database of its own on the embedded postgres, and the suite's owner client. */
  public static class PackagedDirect implements QuarkusTestProfile {

    private static final String URL_PROPERTY = "qits.test.packaged-direct-it.db-url";

    @Override
    public Map<String, String> getConfigOverrides() {
      return Map.of(
          "QITS_RESOURCE_DB_URL", databaseUrl(),
          "QITS_RESOURCE_DB_USERNAME", EmbeddedPg.USER,
          "QITS_RESOURCE_DB_PASSWORD", EmbeddedPg.PASSWORD,
          "QITS_RESOURCE_EVENTSTREAM_URL", EmbeddedPg.url("idp_packaged_direct_it_eventstream"),
          "QITS_RESOURCE_EVENTSTREAM_USERNAME", EmbeddedPg.USER,
          "QITS_RESOURCE_EVENTSTREAM_PASSWORD", EmbeddedPg.PASSWORD,
          "qits.idp.clients", IdpSurface.OWNER,
          "qits.idp.client." + IdpSurface.OWNER + ".secret", IdpSurface.OWNER_SECRET);
    }

    @Override
    public List<TestResourceEntry> testResources() {
      return List.of(new TestResourceEntry(PackagedDirectIngressResource.class));
    }

    private static synchronized String databaseUrl() {
      String recorded = System.getProperty(URL_PROPERTY);
      if (recorded != null) {
        return recorded;
      }
      String url = EmbeddedPg.url("idp_packaged_direct_it");
      System.setProperty(URL_PROPERTY, url);
      return url;
    }
  }

  @Test
  public void theLoginPageIsServedOnBothPorts() {
    for (RequestSpecification on : List.of(given(), overTls())) {
      on.get("/idp/login")
          .then()
          .statusCode(200)
          .contentType(ContentType.HTML)
          .body(containsString(BASE_HREF));
    }
    overTls().get("/idp/").then().statusCode(200).body(containsString(BASE_HREF));
  }

  @Test
  public void thePlainPortAnswersAsBefore() {
    IdpSurface.answersAsBehindTheEdge(() -> given());
  }

  @Test
  public void theTlsPortAnswersAsBefore() {
    IdpSurface.answersAsBehindTheEdge(IdpPackagedDirectIngressIT::overTls);
  }

  private static RequestSpecification overTls() {
    return given()
        .relaxedHTTPSValidation()
        .baseUri("https://localhost")
        .port(Integer.parseInt(System.getProperty(PackagedDirectIngressResource.TLS_PORT)))
        .header("Host", DirectIngressProfile.HOST);
  }
}
