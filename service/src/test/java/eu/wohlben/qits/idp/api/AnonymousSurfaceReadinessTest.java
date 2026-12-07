package eu.wohlben.qits.idp.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * qits-3399: readiness is DOWN unless discovery and the key set answer 200 to a caller with no
 * credential. The answers come from a stand-in server here, so the gate that shipped in
 * 2026.1207.134213 (401 on both) is replayed without booting idp with it on; the UP side against
 * the real service is asserted wherever the suite probes {@code /idp/q/health/ready}
 * (IdpSurface, TokenIssuanceBootstrapIT, the packaged ITs).
 */
class AnonymousSurfaceReadinessTest {

  private HttpServer server;

  private final List<String> authorizations = new CopyOnWriteArrayList<>();

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop(0);
    }
  }

  @Test
  void upWhenBothAnswer200Anonymously() throws Exception {
    HealthCheckResponse response = probe(Map.of());

    assertEquals(HealthCheckResponse.Status.UP, response.getStatus());
    assertEquals(AnonymousSurfaceReadiness.NAME, response.getName());
    assertEquals("200", data(response).get("/.well-known/openid-configuration"));
    assertEquals("200", data(response).get("/jwks"));
    assertEquals(List.of(), authorizations, "the probe presents no credential");
  }

  @Test
  void downWhenTheGateRefusesBoth() throws Exception {
    HealthCheckResponse response =
        probe(Map.of("/idp/.well-known/openid-configuration", 401, "/idp/jwks", 401));

    assertEquals(HealthCheckResponse.Status.DOWN, response.getStatus());
    assertEquals("401", data(response).get("/.well-known/openid-configuration"));
    assertEquals("401", data(response).get("/jwks"));
  }

  @Test
  void downWhenOnlyTheKeySetFails() throws Exception {
    HealthCheckResponse response = probe(Map.of("/idp/jwks", 500));

    assertEquals(HealthCheckResponse.Status.DOWN, response.getStatus());
    assertEquals("200", data(response).get("/.well-known/openid-configuration"));
    assertEquals("500", data(response).get("/jwks"));
  }

  @Test
  void downWhenNothingListens() throws Exception {
    int port;
    try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      port = socket.getLocalPort();
    }

    HealthCheckResponse response =
        new AnonymousSurfaceReadiness()
            .probe("http://localhost:" + port + "/idp")
            .get(10, TimeUnit.SECONDS);

    assertEquals(HealthCheckResponse.Status.DOWN, response.getStatus());
    assertTrue(
        String.valueOf(data(response).get("/jwks")).startsWith("unreachable: "),
        () -> "was " + data(response));
  }

  /** Every path answers 200 unless {@code statuses} names another code for it. */
  private HealthCheckResponse probe(Map<String, Integer> statuses) throws Exception {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(
        "/",
        exchange -> {
          String authorization = exchange.getRequestHeaders().getFirst("Authorization");
          if (authorization != null) {
            authorizations.add(authorization);
          }
          int status = statuses.getOrDefault(exchange.getRequestURI().getPath(), 200);
          byte[] body = "{}".getBytes();
          exchange.sendResponseHeaders(status, body.length);
          exchange.getResponseBody().write(body);
          exchange.close();
        });
    server.start();
    return new AnonymousSurfaceReadiness()
        .probe("http://localhost:" + server.getAddress().getPort() + "/idp")
        .get(10, TimeUnit.SECONDS);
  }

  private static Map<String, Object> data(HealthCheckResponse response) {
    return response.getData().map(HashMap::new).orElseGet(HashMap::new);
  }
}
