// Package auth manages accounts, sessions and the connection to an identity
// provider.
package auth

import (
	"unicode/utf8"

	"github.com/alexedwards/argon2id"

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

func checkPassword(password, hash string) bool {
	if len(password) > 1024 {
		return false
	}
	hashing <- struct{}{}
	defer func() { <-hashing }()
	ok, err := argon2id.ComparePasswordAndHash(password, hash)
	return ok && err == nil
}
