import java.security.*;
import javax.crypto.*;
import javax.net.ssl.*;

public class TpCrypto {
    void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: JV-KPG-RSA:critical
        kpg.initialize(1024);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // expect: JV-KPG:medium
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // expect: JV-CIPHER-RSA:high
        Cipher aes = Cipher.getInstance("AES"); // expect: JV-CIPHER-ECB:high
        Cipher des = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: JV-CIPHER-WEAK:critical
        Signature sig = Signature.getInstance("SHA256withECDSA"); // expect: JV-SIGNATURE:medium
        Signature old = Signature.getInstance("SHA1withRSA"); // expect: JV-SIGNATURE:critical
        KeyAgreement ka = KeyAgreement.getInstance("X25519"); // expect: JV-KEYAGREEMENT:high
        MessageDigest md = MessageDigest.getInstance("MD5"); // expect: JV-MESSAGEDIGEST-WEAK:medium
        Mac mac = Mac.getInstance("HmacSHA1"); // expect: JV-MAC-WEAK:low
        SSLContext ctx = SSLContext.getInstance("TLSv1.1"); // expect: JV-TLS-LEGACY:high
        SSLParameters p = new SSLParameters();
        p.setNamedGroups(new String[] {"x25519", "secp256r1"}); // expect: JV-TLS-NAMEDGROUPS:high
    }
}
