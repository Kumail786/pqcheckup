package main

import "golang.org/x/crypto/ssh"

func client() *ssh.ClientConfig {
	return &ssh.ClientConfig{
		HostKeyCallback: ssh.InsecureHostKeyCallback(), // expect: GO-SSH-ALGORITHMS:high
		Config:          ssh.Config{KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}}, // expect: GO-SSH-ALGORITHMS:high
	}
}
