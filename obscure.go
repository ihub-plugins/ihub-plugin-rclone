package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"unicode/utf8"
)

// cryptKey is the 32-byte constant from rclone's fs/config/obscure/obscure.go.
var cryptKey = []byte{
	0x9C, 0x93, 0x5B, 0x48, 0x73, 0x0A, 0x55, 0x4D,
	0x6B, 0xFD, 0x7C, 0x63, 0xC8, 0x86, 0xA9, 0x2B,
	0xD3, 0x90, 0x19, 0x8E, 0xB8, 0x12, 0x8A, 0xFB,
	0xF4, 0xDE, 0x16, 0x2B, 0x8B, 0x95, 0xF6, 0x38,
}

// Obscure encodes plaintext into rclone's base64url(iv || AES-256-CTR(plaintext)) form.
// Computed in-process so plaintext never travels in argv (where ps would expose it).
func Obscure(plain string) string {
	iv := make([]byte, 16)
	_, _ = rand.Read(iv)
	block, _ := aes.NewCipher(cryptKey)
	stream := cipher.NewCTR(block, iv)
	out := make([]byte, len(plain))
	stream.XORKeyStream(out, []byte(plain))
	full := append(append([]byte{}, iv...), out...)
	return base64.RawURLEncoding.EncodeToString(full)
}

// Reveal decodes an rclone-obscured string (used by roundtrip self-tests).
func Reveal(text string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return "", err
	}
	if len(raw) < 16 {
		return "", errors.New("input too short when revealing password")
	}
	iv, body := raw[:16], raw[16:]
	block, err := aes.NewCipher(cryptKey)
	if err != nil {
		return "", err
	}
	stream := cipher.NewCTR(block, iv)
	out := make([]byte, len(body))
	stream.XORKeyStream(out, body)
	if !utf8.Valid(out) {
		return "", errors.New("revealed bytes are not valid UTF-8")
	}
	return string(out), nil
}
