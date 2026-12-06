import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm

val token = Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact() // expect: JV-JWT-RS256:medium
val es = JWSAlgorithm.ES256 // expect: JV-JWT-ES256:medium
val alg = Algorithm.RSA256(publicKey, privateKey) // expect: JV-JWT-RS256:medium
val parser = Jwts.parser().unsecured().build() // expect: JV-JWT-NONE:critical
