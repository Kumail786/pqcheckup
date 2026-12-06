using System.Security.Authentication;
using System.Security.Cryptography;

class TnSafe
{
    // var md5 = MD5.Create();
    /* RSA.Create(512); */
    void Run()
    {
        var sha = SHA256.Create();
        var gcm = new AesGcm(key, 16);
        var protocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        var description = "DES.Create is obsolete";
        var verbatim = @"C:\path\MD5";
        var url = "https://example.com//MD5";
    }
}
