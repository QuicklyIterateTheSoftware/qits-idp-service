package eu.wohlben.qits.idp.ingress;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;

/** {@link AnyDeployerPairCase} with the edges' self-signed placeholder. */
@QuarkusTest
@TestProfile(AnyDeployerPairPlaceholderTest.Profile.class)
class AnyDeployerPairPlaceholderTest extends AnyDeployerPairCase {

  public static class Profile extends AnyDeployerPairCase.Profile {
    public Profile() {
      super("placeholder");
    }
  }
}
