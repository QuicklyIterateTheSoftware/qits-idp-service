package eu.wohlben.qits.idp.ingress;

import eu.wohlben.qits.certificates.client.FixedCertificatesAccess;
import io.quarkus.test.junit.QuarkusTestProfile;
import java.security.cert.TrustAnchor;
import java.util.List;
import java.util.Set;

/**
 * A deployment with {@code tls: wildcard} on the domain {@code wohlben.eu}. The deployer's
 * variables come from {@link DirectIngressResource}, at run time only. Nothing here turns direct
 * ingress on by itself.
 *
 * <p>qits-certificates-client (qits-3258) checks the deployer's files against the public roots, so
 * the profile selects the library's {@link FixedCertificatesAccess}: {@link TestCa} stands in for
 * the public root and for the server of the fake qits-certificates.
 */
public class DirectIngressProfile implements QuarkusTestProfile {

  public DirectIngressProfile() {
    FixedCertificatesAccess.use(
        FakeCertificates.BEARER, TestCa.trust(), Set.of(new TrustAnchor(TestCa.ROOT, null)), Set.of());
  }

  @Override
  public Set<Class<?>> getEnabledAlternatives() {
    return Set.of(FixedCertificatesAccess.class);
  }

  static final String DOMAIN = "wohlben.eu";

  static final String HOST = "idp.qits." + DOMAIN;

  @Override
  public List<TestResourceEntry> testResources() {
    return List.of(new TestResourceEntry(DirectIngressResource.class));
  }
}
