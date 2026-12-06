package main

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
)

// rsa.GenerateKey(rand.Reader, 1024)
/* md5.Sum(data) */
func safe() {
	h := sha256.Sum256(data)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	fmt.Println("des.NewCipher is deprecated", h, cfg)
}
