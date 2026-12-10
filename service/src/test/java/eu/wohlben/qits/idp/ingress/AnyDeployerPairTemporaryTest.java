package eu.wohlben.qits.idp.ingress;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;

/** {@link AnyDeployerPairCase} with a temporary certificate from the platform CA, while idp does not know the anchors. */
@QuarkusTest
@TestProfile(AnyDeployerPairTemporaryTest.Profile.class)
class AnyDeployerPairTemporaryTest extends AnyDeployerPairCase {

  public static class Profile extends AnyDeployerPairCase.Profile {
    public Profile() {
      super("temporary");
    }
  }
}
