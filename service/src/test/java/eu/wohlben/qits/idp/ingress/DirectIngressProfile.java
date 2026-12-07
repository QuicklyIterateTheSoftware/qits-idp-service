package eu.wohlben.qits.idp.ingress;

import io.quarkus.test.junit.QuarkusTestProfile;
import java.util.List;

/**
 * A deployment with {@code tls: wildcard} on the domain {@code wohlben.eu}. The deployer's
 * variables come from {@link DirectIngressResource}, at run time only. Nothing here turns direct
 * ingress on by itself.
 */
public class DirectIngressProfile implements QuarkusTestProfile {

  static final String DOMAIN = "wohlben.eu";

  static final String HOST = "idp.qits." + DOMAIN;

  @Override
  public List<TestResourceEntry> testResources() {
    return List.of(new TestResourceEntry(DirectIngressResource.class));
  }
}
