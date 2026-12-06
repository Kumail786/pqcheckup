package main

type rsaStub struct{}

func (rsaStub) Encrypt() {}

var md5sum = "d41d8cd98f00b204e9800998ecf8427e"

func describe() string { return "ecdsa.Sign and rsa keys" }

// URL with slashes: "https://example.com//x" is a string, not a comment.
var link = "https://example.com//ed25519.GenerateKey"
