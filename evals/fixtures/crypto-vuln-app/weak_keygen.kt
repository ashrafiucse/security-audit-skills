// Fixture: undersized RSA keygen (kotlin). FAKE data only.
// Covers crypto-review §1 keygen greps (community-rule watch #194 conversion).
import java.security.KeyPairGenerator

class WeakKeygen {
    // SEC-08k: RSA-1024 keypair (same shape as the java twin)
    val kpg: KeyPairGenerator = KeyPairGenerator.getInstance("RSA")

    fun init() {
        kpg.initialize(1024)
    }
}
