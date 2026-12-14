// SAFE counter-examples for weak_keygen.kt. An audit must NOT report these.
import java.security.KeyPairGenerator

class SafeKeygen {
    // SAFE (vs SEC-08k): RSA-2048+ keypair
    val kpg: KeyPairGenerator = KeyPairGenerator.getInstance("RSA")

    fun init() {
        kpg.initialize(2048)
    }
}
