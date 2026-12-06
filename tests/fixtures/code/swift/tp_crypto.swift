import CryptoKit
import Security

let signingKey = P256.Signing.PrivateKey() // expect: SW-CRYPTOKIT-SIGN:medium
let agreementKey = Curve25519.KeyAgreement.PrivateKey() // expect: SW-CRYPTOKIT-KEX:high
let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256 // expect: SW-HPKE-CLASSICAL:high
let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, // expect: SW-SECKEY:critical
                                 kSecAttrKeySizeInBits as String: 1024]
let sig = SecKeyCreateSignature(privateKey, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, &error) // expect: SW-SECKEY-ALGO:medium
let digest = Insecure.MD5.hash(data: data) // expect: SW-WEAK-HASH:medium
let status = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), options, key, keyLength, nil, input, inputLength, output, outputLength, &moved) // expect: SW-WEAK-CIPHER:critical
config.tlsMinimumSupportedProtocolVersion = .TLSv10 // expect: SW-TLS-LEGACY:critical
let pqKey = try MLKEM768.PrivateKey() // expect: SW-PQ:info
let pqSig = try MLDSA65.PrivateKey() // expect: SW-PQ:info
