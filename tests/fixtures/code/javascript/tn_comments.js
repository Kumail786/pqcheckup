// crypto.createHash("md5")
/* const k = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 }); */
const crypto = require("crypto");
const url = "https://example.com//createHash";
/**
 * jwt.sign(payload, key, { algorithm: "RS256" })
 * crypto.createCipheriv("des-ede3-cbc", key, iv)
 */
module.exports = { crypto, url };
