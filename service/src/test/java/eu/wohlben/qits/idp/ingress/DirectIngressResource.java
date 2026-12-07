package eu.wohlben.qits.idp.ingress;

import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * What the deployer hands a {@code tls: wildcard} service: a certificate pair written before the
 * service starts, the two variables that name it, the name it serves and the domain.
 *
 * <p>Values from a test resource reach the running service only, never the build, as they do for a
 * deployed image. So the build behind {@link DirectIngressProfile} is the build that runs behind the
 * edge.
 */
public class DirectIngressResource implements QuarkusTestResourceLifecycleManager {

  @Override
  public Map<String, String> start() {
    TlsFiles files;
    try {
      files = new TlsFiles(Files.createDirectories(Path.of("target", "direct-ingress-tls")));
      files.write(1);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
    return Map.of(
        "QITS_TLS_CERT_FILE", files.cert.toString(),
        "QITS_TLS_KEY_FILE", files.key.toString(),
        "QITS_SERVED_HOSTS", DirectIngressProfile.HOST,
        "QITS_DOMAIN", DirectIngressProfile.DOMAIN);
  }

  @Override
  public void stop() {}
}
