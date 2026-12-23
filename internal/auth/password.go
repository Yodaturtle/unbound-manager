// Package auth manages accounts, sessions and the connection to an identity
// provider.
package auth

import (
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/alexedwards/argon2id"
	"golang.org/x/crypto/scrypt"

	"unbound-dns-manager/internal/apperr"
)

const minPassword = 12

var hashParams = &argon2id.Params{Memory: 19 * 1024, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// hashing limits parallel calculations, each of which needs a lot of memory.
var hashing = make(chan struct{}, 4)

// dummyHash keeps the response time equal for unknown accounts.
var dummyHash, _ = argon2id.CreateHash("unknown account", hashParams)

func hashPassword(password string) (string, error) {
	if n := utf8.RuneCountInString(password); n < minPassword || len(password) > 1024 {
		return "", apperr.Bad("password_length").With("min", minPassword).On("password")
	}
	return argon2id.CreateHash(password, hashParams)
}

// checkPassword verifies a password. Hashes of earlier versions are accepted
// and reported as outdated.
func checkPassword(password, hash string) (ok, outdated bool) {
	if len(password) > 1024 {
		return false, false
	}
	hashing <- struct{}{}
	defer func() { <-hashing }()
	if rest, found := strings.CutPrefix(hash, "scrypt$"); found {
		return checkScrypt(password, strings.Split(rest, "$")), true
	}
	ok, err := argon2id.ComparePasswordAndHash(password, hash)
	return ok && err == nil, false
}

// argonAny hashes an existing password regardless of the current length rule.
func argonAny(password string) (string, error) { return argon2id.CreateHash(password, hashParams) }

func checkScrypt(password string, parts []string) bool {
	if len(parts) != 5 {
		return false
	}
	n, err1 := strconv.Atoi(parts[0])
	r, err2 := strconv.Atoi(parts[1])
	p, err3 := strconv.Atoi(parts[2])
	salt, err4 := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[3], "="))
	want, err5 := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[4], "="))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || n > 1<<17 || r > 16 || p > 4 || len(want) < 16 {
		return false
	}
	got, err := scrypt.Key([]byte(password), salt, n, r, p, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}
