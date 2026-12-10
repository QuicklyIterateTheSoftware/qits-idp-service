package eu.wohlben.qits.idp.ingress;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;

/** {@link AnyDeployerPairCase} with an expired certificate. */
@QuarkusTest
@TestProfile(AnyDeployerPairExpiredTest.Profile.class)
class AnyDeployerPairExpiredTest extends AnyDeployerPairCase {

  public static class Profile extends AnyDeployerPairCase.Profile {
    public Profile() {
      super("expired");
    }
  }
}
