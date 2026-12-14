// SAFE counter-examples for weak_keygen.java. An audit must NOT report these.
import java.security.KeyPairGenerator;

public class SafeKeygen {
    // SAFE (vs SEC-08j): RSA-2048+ keypair
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");

    {
        kpg.initialize(2048);
    }
}
