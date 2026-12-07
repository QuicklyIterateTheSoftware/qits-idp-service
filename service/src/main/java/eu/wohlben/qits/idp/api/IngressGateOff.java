package eu.wohlben.qits.idp.api;

import io.smallrye.config.ConfigSourceContext;
import io.smallrye.config.ConfigSourceFactory;
import io.smallrye.config.PropertiesConfigSource;
import java.util.List;
import java.util.Map;
import org.eclipse.microprofile.config.spi.ConfigSource;

/**
 * Keeps qits-ingress-core's gate off in idp, in every build (qits-3260).
 *
 * <p>idp judges its own credentials, and most of {@code /idp/} is anonymous by design: the login
 * page, discovery, the key set, the token API. Every service needs them at boot, so a gate here
 * takes the platform down. With the gate off, the docker realm, session paths and anonymous paths
 * do not act.
 *
 * <p><b>Why a source and not a line in {@code application.properties}.</b> The library switches
 * the gate on from a run-time source at ordinal 150 when the deployer hands over the certificate.
 * In the JVM build, {@code application.properties} is read at run time at ordinal 250 and wins. In
 * the native image it is not: its values are recorded at build time into the source "Runtime
 * Values", ordinal 0, so the library's 150 wins. That is what released 2026.1207.134213 with the
 * gate on and refused discovery, the key set and the login page. A run-time source is registered
 * in both builds, at the same ordinal.
 *
 * <p>Ordinal {@value #ORDINAL}: above the library (150), below the environment (300), so the
 * setting {@code QITS_INGRESS_AUTH_ENABLED} still decides when an operator sets it.
 */
public class IngressGateOff implements ConfigSourceFactory {

  static final int ORDINAL = 200;

  static final String NAME = "qits-idp ingress gate off";

  static final String GATE = "qits.ingress.auth.enabled";

  @Override
  public Iterable<ConfigSource> getConfigSources(ConfigSourceContext context) {
    return List.of(new PropertiesConfigSource(Map.of(GATE, "false"), NAME, ORDINAL));
  }
}
