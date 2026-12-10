package eu.wohlben.qits.idp.ingress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.client.ClientConfig;
import io.quarkus.runtime.configuration.DurationConverter;
import io.smallrye.config.ConfigSourceFactory;
import io.smallrye.config.ConfigValue;
import io.smallrye.config.EnvConfigSource;
import io.smallrye.config.PropertiesConfigSource;
import io.smallrye.config.SmallRyeConfig;
import io.smallrye.config.SmallRyeConfigBuilder;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.ServiceLoader;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;

/**
 * idp's configuration resolved the way the NATIVE image resolves it under the deployer's variables
 * for {@code tls: wildcard} (qits-3260).
 *
 * <p>The released image 2026.1207.134213 logged {@code gate on} although {@code
 * application.properties} said {@code qits.ingress.auth.enabled=false}. Measured in that binary
 * with {@code smallrye.config.log.values}: the key came from "qits-ingress-core direct ingress"
 * (ordinal 150). The binary has no {@code application.properties} source at 250; Quarkus records
 * the file's values at build time into the source "Runtime Values", which {@code
 * AbstractConfigBuilder} registers at ordinal 0. The JVM build reads the file at run time at 250,
 * so every {@code @QuarkusTest} and the packaged jar saw the gate off.
 *
 * <p>qits-ingress-core 2026.1207.153532 fixed this in the library: its source now sits just above
 * the defaults ({@code Integer.MIN_VALUE + 1000}), below "Runtime Values". So from that version an
 * {@code application.properties} line holds in the native image too. idp keeps {@code
 * IngressGateOff} all the same, so the gate does not depend on the library's ordinal.
 *
 * <p>So this test builds no Quarkus application. It builds the configuration from the same parts
 * the native binary has: this module's {@code application.properties} (the prod profile) as
 * "Runtime Values" at 0, the deployer's variables as the environment at 300, and the run-time
 * config source factories found on the class path, as Quarkus finds them.
 */
class NativeConfigResolutionTest {

  /** What the deployer set on the released service (qits-deployments-service, tls: wildcard). */
  private static final Map<String, String> DEPLOYER =
      Map.of(
          "QITS_TLS_CERT_FILE", "/run/qits/tls/lets-encrypt.crt",
          "QITS_TLS_KEY_FILE", "/run/qits/tls/lets-encrypt.key",
          "QITS_SERVED_HOSTS", "idp.qits.wohlben.eu",
          "QITS_RESOURCE_CERTIFICATE_SERIAL", "1",
          "QITS_DOMAIN", "wohlben.eu",
          "QITS_ENVIRONMENT", "dev",
          "QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-idp",
          "QITS_RESOURCE_IDP_CLIENT_SECRET", "secret");

  /** The keys qits-ingress-core's run-time source sets when the certificate is handed over. */
  private static final List<String> LIBRARY_KEYS =
      List.of(
          "quarkus.http.tls-configuration-name",
          "quarkus.http.ssl-port",
          "qits.ingress.auth.enabled",
          "qits.ingress.cors.enabled",
          "qits.ingress.shutdown.delay",
          "qits.ingress.hosts");

  /** qits-certificates-client's keys (qits-3258); the service relies on their defaults. */
  private static final List<String> CLIENT_KEYS =
      List.of(
          "qits.certificates.client.enabled",
          "qits.certificates.client.url",
          "qits.certificates.client.poll",
          "qits.certificates.client.timeout");

  @Test
  void theGateIsOffInTheNativeImageWithTheCertificateHandedOver() throws Exception {
    SmallRyeConfig config = nativeConfig(runtimeValues(), DEPLOYER, factory -> true);
    // Direct ingress is on in this resolution ...
    assertEquals("qits-wildcard", config.getRawValue("quarkus.http.tls-configuration-name"));
    assertEquals("true", config.getRawValue("qits.ingress.cors.enabled"));
    // ... and the gate is off, from idp's own run-time source.
    ConfigValue gate = config.getConfigValue("qits.ingress.auth.enabled");
    assertEquals("false", gate.getValue());
    assertTrue(gate.getSourceName().contains("qits-idp ingress gate off"), gate.getSourceName());
  }

  @Test
  void anApplicationPropertiesLineHoldsInTheNativeImageWithThisLibrary() throws Exception {
    // The released 2026.1207.134213: the line in application.properties, and no source of idp's.
    // With qits-ingress-core 2026.1207.130104 the library's source (ordinal 150) won and the gate
    // went on. From 2026.1207.153532 the library yields to "Runtime Values" and the line holds.
    Map<String, String> released = runtimeValues();
    released.put("qits.ingress.auth.enabled", "false");
    SmallRyeConfig config =
        nativeConfig(
            released,
            DEPLOYER,
            factory -> !factory.getClass().getSimpleName().equals("IngressGateOff"));
    ConfigValue gate = config.getConfigValue("qits.ingress.auth.enabled");
    assertEquals("false", gate.getValue());
    assertTrue(gate.getSourceName().contains("Runtime Values"), gate.getSourceName());
  }

  @Test
  void theSettingStillDecides() throws Exception {
    Map<String, String> environment = new HashMap<>(DEPLOYER);
    environment.put("QITS_INGRESS_AUTH_ENABLED", "true");
    SmallRyeConfig config = nativeConfig(runtimeValues(), environment, factory -> true);
    assertEquals("true", config.getRawValue("qits.ingress.auth.enabled"));
  }

  @Test
  void applicationPropertiesSetsNoKeyTheLibrarySets() throws Exception {
    // Such a line holds in the JVM build and silently not in the native image.
    Map<String, String> values = runtimeValues();
    for (String key : LIBRARY_KEYS) {
      assertTrue(
          !values.containsKey(key),
          key + " is set in application.properties; set it in a run-time source (IngressGateOff)");
    }
    for (String key : CLIENT_KEYS) {
      assertTrue(
          !values.containsKey(key),
          key + " is set in application.properties; the native image would bake it in at build time");
    }
  }

  @Test
  void theCertificateClientResolvesToTheReloadInMemory() throws Exception {
    // qits-certificates-client (qits-3258) ships no config source, only mapping defaults, which
    // rank below "Runtime Values" (0). No line of this service sets one of its keys, so the native
    // image resolves the reload the service intends: from qits-certificates in this environment,
    // every 10 minutes.
    SmallRyeConfig config = nativeConfig(runtimeValues(), DEPLOYER, factory -> true);
    for (String key : CLIENT_KEYS) {
      ConfigValue value = config.getConfigValue(key);
      assertTrue(
          value.getValue() == null || value.getSourceOrdinal() == Integer.MIN_VALUE,
          key + " comes from " + value.getSourceName() + ", not the library's mapping default");
    }
    ClientConfig client = config.getConfigMapping(ClientConfig.class);
    assertEquals(Optional.empty(), client.enabled());
    assertEquals(
        "https://dev-qits-certificates:8443/certificates/api/public-certificate", client.url());
    assertEquals(Duration.ofMinutes(10), client.poll());
    assertEquals(Duration.ofSeconds(10), client.timeout());
    assertEquals("qits-wildcard", config.getRawValue("quarkus.http.tls-configuration-name"));
    // The fetch's bearer is the `qits` client's, which idp mints from itself over loopback: on in
    // the deployment, no matter what a library ships.
    assertEquals(
        "http://localhost:8080/idp", config.getRawValue("quarkus.oidc-client.qits.auth-server-url"));
    assertEquals("true", config.getRawValue("quarkus.oidc-client.qits.client-enabled"));
    assertEquals("client", config.getRawValue("quarkus.oidc-client.qits.grant.type"));
    // idp is ready with any deployer pair: this line holds over the library's mapping default.
    ConfigValue anyPair = config.getConfigValue("qits.certificates.client.any-deployer-pair");
    assertEquals(0, anyPair.getSourceOrdinal(), anyPair.getSourceName());
    assertEquals(true, client.anyDeployerPair());
  }

  @Test
  void anOperatorSettingStillWinsInTheNativeImage() throws Exception {
    // `qits deployments settings set` reaches the service as an environment variable (300).
    Map<String, String> off = new HashMap<>(DEPLOYER);
    off.put("QITS_CERTIFICATES_CLIENT_ENABLED", "false");
    off.put("QITS_CERTIFICATES_CLIENT_POLL", "1m");
    ClientConfig client =
        nativeConfig(runtimeValues(), off, factory -> true).getConfigMapping(ClientConfig.class);
    assertEquals(Optional.of(false), client.enabled());
    assertEquals(Duration.ofMinutes(1), client.poll());
  }

  private static SmallRyeConfig nativeConfig(
      Map<String, String> runtimeValues,
      Map<String, String> environment,
      Predicate<ConfigSourceFactory> keep) {
    SmallRyeConfigBuilder builder =
        new SmallRyeConfigBuilder()
            .addDefaultInterceptors()
            .withSources(new PropertiesConfigSource(runtimeValues, "Runtime Values", 0))
            .withSources(new EnvConfigSource(environment, 300))
            // Quarkus' own converter, as both builds have it: "10m" is not an ISO-8601 duration.
            .withConverter(Duration.class, 200, new DurationConverter())
            .withMapping(ClientConfig.class);
    for (ConfigSourceFactory factory : ServiceLoader.load(ConfigSourceFactory.class)) {
      if (factory.getClass().getName().startsWith("eu.wohlben.qits.") && keep.test(factory)) {
        builder.withSources(factory);
      }
    }
    return builder.build();
  }

  /** This module's application.properties as the prod build records it. */
  private static Map<String, String> runtimeValues() throws Exception {
    Properties file = new Properties();
    try (Reader reader = Files.newBufferedReader(Path.of("src/main/resources/application.properties"))) {
      file.load(reader);
    }
    Map<String, String> values = new HashMap<>();
    for (String key : file.stringPropertyNames()) {
      if (!key.startsWith("%")) {
        values.putIfAbsent(key, file.getProperty(key));
      }
    }
    for (String key : file.stringPropertyNames()) {
      if (key.startsWith("%prod.")) {
        values.put(key.substring("%prod.".length()), file.getProperty(key));
      }
    }
    return values;
  }
}
