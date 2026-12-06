const forge = require("node-forge");
const NodeRSA = require("node-rsa");
const EC = require("elliptic").ec;
const nacl = require("tweetnacl");
const { ethers } = require("ethers");

const keys = forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 }); // expect: JS-FORGE-RSA:critical
const nr = new NodeRSA({ b: 2048 }); // expect: JS-FORGE-RSA:medium
const secp = new EC("secp256k1"); // expect: JS-CURVE-LIBS:medium
const boxKeys = nacl.box.keyPair(); // expect: JS-CURVE-LIBS:high
const wallet = ethers.Wallet.createRandom(); // expect: JS-WEB3-SECP256K1:medium
async function webcrypto() {
  return crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt"]); // expect: JS-WEBCRYPTO:high
}
