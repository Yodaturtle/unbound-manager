// Package secretbox encrypts configuration secrets at rest with AES-256-GCM.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"unbound-dns-manager/internal/config"
)

const prefix = "v2:"

type Box struct {
	aead cipher.AEAD
	// Generated reports that the application created its own key file, which
	// the operator has to include in backups.
	Generated bool
}

func New(key []byte) (*Box, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// ParseKey decodes a 256-bit key written as 64 hexadecimal characters.
func ParseKey(raw string) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(key) != 32 {
		return nil, errors.New("the encryption key must consist of 64 hexadecimal characters")
	}
	return key, nil
}

// Open loads the key from ENCRYPTION_KEY(_FILE) or creates one below dataDir.
func Open(dataDir string) (*Box, error) {
	raw, ok, err := config.Value("ENCRYPTION_KEY")
	if err != nil {
		return nil, err
	}
	if ok {
		key, err := ParseKey(raw)
		if err != nil {
			return nil, fmt.Errorf("ENCRYPTION_KEY: %w", err)
		}
		return New(key)
	}
	path := filepath.Join(dataDir, "secrets", "application.key")
	stored, err := os.ReadFile(path) // #nosec G304 -- fixed path below the data directory
	if errors.Is(err, os.ErrNotExist) {
		fresh := make([]byte, 32)
		if _, err := rand.Read(fresh); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		stored = []byte(hex.EncodeToString(fresh) + "\n")
		if err := os.WriteFile(path, stored, 0o400); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	key, err := ParseKey(string(stored))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	box, err := New(key)
	if box != nil {
		box.Generated = true
	}
	return box, err
}

func (b *Box) Seal(plain string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b.aead.Seal(nonce, nonce, []byte(plain), nil)), nil
}

func (b *Box) Unseal(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if legacy, ok := strings.CutPrefix(value, "v1:"); ok {
		return b.unsealV1(legacy)
	}
	body, ok := strings.CutPrefix(value, prefix)
	if !ok {
		return "", errors.New("unknown secret format")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", errors.New("secret is damaged")
	}
	plain, err := b.aead.Open(nil, raw[:b.aead.NonceSize()], raw[b.aead.NonceSize():], nil)
	if err != nil {
		return "", errors.New("secret cannot be decrypted with the current key")
	}
	return string(plain), nil
}

// unsealV1 reads the iv:tag:ciphertext layout of releases before 0.5.
func (b *Box) unsealV1(body string) (string, error) {
	parts := strings.Split(body, ":")
	if len(parts) != 3 {
		return "", errors.New("secret is damaged")
	}
	var fields [3][]byte
	for i, p := range parts {
		raw, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil {
			return "", errors.New("secret is damaged")
		}
		fields[i] = raw
	}
	if len(fields[0]) != b.aead.NonceSize() {
		return "", errors.New("secret is damaged")
	}
	plain, err := b.aead.Open(nil, fields[0], append(fields[2], fields[1]...), nil)
	if err != nil {
		return "", errors.New("secret cannot be decrypted with the current key")
	}
	return string(plain), nil
}
