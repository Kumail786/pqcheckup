using System.Security.Authentication;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

class TpCrypto
{
    void Run()
    {
        using var weak = RSA.Create(1024); // expect: CS-RSA-CREATE:critical
        using var rsa = RSA.Create(); // expect: CS-RSA-CREATE:medium
        var ct = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256); // expect: CS-RSA-ENCRYPT:high
        var sig = rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1); // expect: CS-RSA-SIGN:critical
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect: CS-ECDSA:medium
        using var ecdh = ECDiffieHellman.Create(); // expect: CS-ECDH:high
        using var dsa = DSA.Create(); // expect: CS-DSA:critical
        using var md5 = MD5.Create(); // expect: CS-WEAK-HASH:medium
        using var tdes = TripleDES.Create(); // expect: CS-WEAK-CIPHER:critical
        aes.Mode = CipherMode.ECB; // expect: CS-ECB:high
        var protocols = SslProtocols.Tls | SslProtocols.Tls12; // expect: CS-TLS-LEGACY:critical
        var creds = new SigningCredentials(key, SecurityAlgorithms.RsaSha256); // expect: CS-JWT:medium
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // expect: CS-PQ:info
        var gen = new RsaKeyPairGenerator(); // expect: CS-BC:medium
        var u = "https://example.com//x"; using var sha1 = SHA1.Create(); // expect: CS-WEAK-HASH:medium
    }
}
