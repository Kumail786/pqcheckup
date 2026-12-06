import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.net.ssl.SSLContext;

class TnSafe {
    // Cipher.getInstance("DES/ECB/PKCS5Padding");
    /* KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(512); */
    void run() throws Exception {
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        Mac mac = Mac.getInstance("HmacSHA256");
        String description = "DES and RC4 are legacy";
        String url = "https://example.com/*not-a-comment*/";
    }
}
