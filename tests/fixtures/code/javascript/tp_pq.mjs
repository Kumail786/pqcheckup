import { ml_kem768 } from "@noble/post-quantum/ml-kem.js"; // expect: JS-PQ:info
import kyber from "crystals-kyber"; // expect: JS-PQ-PRESTANDARD:low

const { publicKey } = crypto.generateKeyPairSync("ml-kem-768"); // expect: JS-PQ:info
export { ml_kem768, kyber, publicKey };
