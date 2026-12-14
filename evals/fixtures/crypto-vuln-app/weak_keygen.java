// Fixture: undersized RSA keygen (java). FAKE data only.
// Covers crypto-review §1 keygen greps (community-rule watch #194 conversion).
import java.security.KeyPairGenerator;

public class WeakKeygen {
    // SEC-08j: RSA-1024 keypair (below NIST 800-57 floor)
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");

    {
        kpg.initialize(1024);
    }
}
