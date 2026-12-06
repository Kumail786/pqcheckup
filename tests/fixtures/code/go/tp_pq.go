package main

import (
	"crypto/mlkem"
	"crypto/tls"

	"github.com/cloudflare/circl/kem/kyber/kyber768" // expect: GO-PQ-PRESTANDARD:low
	"github.com/cloudflare/circl/sign/mldsa/mldsa65" // expect: GO-PQ:info
	"github.com/golang-jwt/jwt/v5"
)

func pq() {
	dk, _ := mlkem.GenerateKey768() // expect: GO-PQ:info
	cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} // expect: GO-TLS-CURVES:info
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims) // expect: GO-JWT:medium
	// GODEBUG=tlsmlkem=0 would turn it off
}
