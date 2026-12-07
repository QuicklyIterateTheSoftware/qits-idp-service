package eu.wohlben.qits.idp.api;

import io.quarkus.runtime.LaunchMode;
import io.smallrye.health.api.AsyncHealthCheck;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.eclipse.microprofile.config.ConfigProvider;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.HealthCheckResponseBuilder;
import org.eclipse.microprofile.health.Readiness;

/**
 * Readiness holds until this very process answers its anonymous surface: discovery and the key set,
 * fetched over its own plain listener with no credential (qits-3399).
 *
 * <p><b>Why.</b> The deployer's health gate curls {@code /idp/q/health/ready} on the new task and
 * stops the old one once it answers. Health paths are anonymous at every layer, so on its own the
 * probe proved nothing about the two documents every service reads at boot: release
 * 2026.1207.134213 went ACTIVE with qits-ingress-core's gate on, answered 401 for discovery and the
 * key set, and locked every service out. With this check a regression there keeps the new task
 * unready, so the deploy rolls back instead of going live.
 *
 * <p><b>Over the wire, not in-process.</b> Calling {@link IdpMetadataController} directly would
 * skip exactly the layers that broke: the router's filters (qits-ingress-core's gate at order
 * -1500), Quarkus' authentication and authorization handlers. The request goes to the plain port on
 * {@code localhost} with no {@code Authorization} header and no cookie, the way a service reads
 * them at boot. The TLS port runs the same router, so the plain port answers for both.
 *
 * <p>Non-blocking: the health endpoint runs async checks on the event loop, and the request this
 * check makes is served by that same server.
 */
@Readiness
@ApplicationScoped
public class AnonymousSurfaceReadiness implements AsyncHealthCheck {

  static final String NAME = "idp anonymous surface";

  /** Relative to {@code quarkus.rest.path}: the paths {@link IdpMetadataController} serves. */
  static final List<String> PATHS = List.of("/.well-known/openid-configuration", "/jwks");

  static final Duration TIMEOUT = Duration.ofSeconds(3);

  private final HttpClient client =
      HttpClient.newBuilder()
          .connectTimeout(TIMEOUT)
          .followRedirects(HttpClient.Redirect.NEVER)
          .build();

  @Override
  public Uni<HealthCheckResponse> call() {
    return Uni.createFrom().completionStage(() -> probe(base()));
  }

  /** Fetches every path under {@code base} anonymously; UP only when each answered 200. */
  CompletableFuture<HealthCheckResponse> probe(String base) {
    Map<String, CompletableFuture<String>> answers = new LinkedHashMap<>();
    for (String path : PATHS) {
      answers.put(path, fetch(URI.create(base + path)));
    }
    return CompletableFuture.allOf(answers.values().toArray(CompletableFuture[]::new))
        .thenApply(
            ignored -> {
              HealthCheckResponseBuilder response = HealthCheckResponse.named(NAME).up();
              answers.forEach(
                  (path, answer) -> {
                    String outcome = answer.join();
                    response.withData(path, outcome);
                    if (!"200".equals(outcome)) {
                      response.down();
                    }
                  });
              return response.build();
            });
  }

  /** The status code as text, or what went wrong. Never completes exceptionally. */
  private CompletableFuture<String> fetch(URI uri) {
    HttpRequest request = HttpRequest.newBuilder(uri).timeout(TIMEOUT).GET().build();
    return client
        .sendAsync(request, HttpResponse.BodyHandlers.discarding())
        .thenApply(response -> String.valueOf(response.statusCode()))
        .exceptionally(failure -> "unreachable: " + rootCause(failure));
  }

  private static String rootCause(Throwable failure) {
    Throwable cause = failure;
    while (cause.getCause() != null) {
      cause = cause.getCause();
    }
    return cause.getClass().getSimpleName()
        + (cause.getMessage() == null ? "" : " " + cause.getMessage());
  }

  /**
   * The plain listener as this process bound it. Read at every call: with port 0 (the tests) Quarkus
   * writes the port it took back into the configuration only once the server is up.
   */
  private static String base() {
    var config = ConfigProvider.getConfig();
    boolean test = LaunchMode.current() == LaunchMode.TEST;
    int port =
        config
            .getOptionalValue(test ? "quarkus.http.test-port" : "quarkus.http.port", Integer.class)
            .orElse(test ? 8081 : 8080);
    String restPath = config.getOptionalValue("quarkus.rest.path", String.class).orElse("/idp");
    return "http://localhost:" + port + restPath;
  }
}
