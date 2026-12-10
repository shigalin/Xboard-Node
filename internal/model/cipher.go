package model

import "strings"

// canonicalCiphers maps every Shadowsocks AEAD cipher name Xray accepts
// (infra/conf cipherFromString: case-insensitive, with its aead_* aliases)
// to the name both Xray and sing-box accept.
var canonicalCiphers = map[string]string{
	"aes-128-gcm":             "aes-128-gcm",
	"aead_aes_128_gcm":        "aes-128-gcm",
	"aes-256-gcm":             "aes-256-gcm",
	"aead_aes_256_gcm":        "aes-256-gcm",
	"chacha20-ietf-poly1305":  "chacha20-ietf-poly1305",
	"chacha20-poly1305":       "chacha20-ietf-poly1305",
	"aead_chacha20_poly1305":  "chacha20-ietf-poly1305",
	"xchacha20-ietf-poly1305": "xchacha20-ietf-poly1305",
	"xchacha20-poly1305":      "xchacha20-ietf-poly1305",
	"aead_xchacha20_poly1305": "xchacha20-ietf-poly1305",
}

// CanonicalCipher returns the one spelling of a Shadowsocks cipher that the
// kernel config and the node's runtime account builder both read, so an
// account added at runtime uses the cipher the kernel started with. Other
// names, the 2022 methods among them, are lowercased.
func CanonicalCipher(name string) string {
	lower := strings.ToLower(name)
	if canonical, ok := canonicalCiphers[lower]; ok {
		return canonical
	}
	return lower
}
