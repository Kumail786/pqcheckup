import java.security.*;
import javax.crypto.KEM;

class TpPq {
    void run() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM-768"); // expect: JV-PQ:info
        KEM kem = KEM.getInstance("ML-KEM"); // expect: JV-PQ:info
        Signature s = Signature.getInstance("ML-DSA-65"); // expect: JV-PQ:info
        KyberParameterSpec spec = KyberParameterSpec.kyber768; // expect: JV-PQ-PRESTANDARD:low
        RSAKeyPairGenerator bc = new RSAKeyPairGenerator(); // expect: JV-BC-LIGHTWEIGHT:medium
    }
}
