const crypto = require("node:crypto");
const tls = require("tls");

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 }); // expect: JS-NODE-RSA-KEYGEN:critical
crypto.generateKeyPair("rsa", { modulusLength: 4096 }, done); // expect: JS-NODE-RSA-KEYGEN:medium
const ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }); // expect: JS-NODE-KEYGEN:medium
const x = crypto.generateKeyPairSync("x25519"); // expect: JS-NODE-KEYGEN:high
const enc = crypto.publicEncrypt(publicKey, Buffer.from("hi")); // expect: JS-NODE-RSA-ENCRYPT:high
const raw = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_NO_PADDING }, enc); // expect: JS-NODE-RSA-ENCRYPT:high, JS-RSA-NO-PADDING:critical
const ecdh = crypto.createECDH("prime256v1"); // expect: JS-NODE-ECDH:high
const dh = crypto.getDiffieHellman("modp2"); // expect: JS-NODE-DH:critical
const signer = crypto.createSign("RSA-SHA256"); // expect: JS-NODE-SIGN:medium
const md5 = crypto.createHash("md5").update(s).digest("hex"); // expect: JS-NODE-WEAK-HASH:medium
const mac = crypto.createHmac("sha1", secret); // expect: JS-NODE-WEAK-HMAC:low
const des = crypto.createCipheriv("des-ede3-cbc", key, iv); // expect: JS-NODE-WEAK-CIPHER:critical
const ecb = crypto.createCipheriv("aes-128-ecb", key, null); // expect: JS-NODE-ECB:high
const server = tls.createServer({ minVersion: "TLSv1", ecdhCurve: "P-256:P-384" }); // expect: JS-TLS-LEGACY:critical, JS-TLS-ECDH-CURVE:high
