package main

import (
	"crypto"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"os"
)

func main() {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024) // expect: GO-RSA-KEYGEN:critical
	key, _ := rsa.GenerateKey(rand.Reader, 3072) // expect: GO-RSA-KEYGEN:medium
	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, msg, nil) // expect: GO-RSA-ENCRYPT:high
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, digest) // expect: GO-RSA-SIGN:critical
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: GO-ECDSA:medium
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader) // expect: GO-ECDH:high
	pub, edk, _ := ed25519.GenerateKey(rand.Reader) // expect: GO-ED25519:medium
	sum := md5.Sum(data) // expect: GO-WEAK-HASH:medium
	block, _ := des.NewTripleDESCipher(k) // expect: GO-WEAK-CIPHER:critical
	cfg := &tls.Config{MinVersion: tls.VersionTLS10} // expect: GO-TLS-LEGACY:critical
	cfg2 := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}} // expect: GO-TLS-CURVES:high
	os.Setenv("GODEBUG", "tlsmlkem=0") // expect: GO-TLS-GODEBUG:high
}
