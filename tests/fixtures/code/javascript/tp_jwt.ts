import jwt from "jsonwebtoken";
import { SignJWT, importPKCS8 } from "jose";

export const token = jwt.sign(payload, key, { algorithm: "RS256" }); // expect: JS-JWT-RS256:medium
jwt.verify(token, pub, { algorithms: ["ES256"] }); // expect: JS-JWT-ES256:medium
const pk = await importPKCS8(pem, "PS256"); // expect: JS-JWT-RS256:medium
const jws = await new SignJWT(claims).setProtectedHeader({ alg: "EdDSA" }).sign(k); // expect: JS-JWT-ES256:medium
jwt.verify(token, "", { algorithms: ["none"] }); // expect: JS-JWT-NONE:critical
