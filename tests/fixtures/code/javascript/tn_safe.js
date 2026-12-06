const crypto = require("crypto");
const tls = require("tls");

const h = crypto.createHash("sha256").update(x).digest("hex");
const c = crypto.createCipheriv("aes-256-gcm", key, iv);
const server = tls.createServer({ minVersion: "TLSv1.2", ecdhCurve: "auto" });
const description = "DES encryption is described here";
const transform = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
