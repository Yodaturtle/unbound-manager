// Package apperr defines errors that are safe to show to API clients.
// The user interface translates the code; Params fill the placeholders.
package apperr

import (
	"errors"
	"net/http"
)

type Error struct {
	Status int            `json:"-"`
	Code   string         `json:"code"`
	Field  string         `json:"field,omitempty"`
	Params map[string]any `json:"params,omitempty"`
	cause  error
}

func (e *Error) Error() string {
	if e.cause != nil {
		return e.Code + ": " + e.cause.Error()
	}
	return e.Code
}

func (e *Error) Unwrap() error { return e.cause }

// With returns a copy that carries an additional placeholder value.
func (e *Error) With(key string, value any) *Error {
	c := *e
	c.Params = map[string]any{}
	for k, v := range e.Params {
		c.Params[k] = v
	}
	c.Params[key] = value
	return &c
}

// On returns a copy that is attached to an input field.
func (e *Error) On(field string) *Error {
	c := *e
	c.Field = field
	return &c
}

// Wrap keeps the internal cause for logging. It is never sent to clients.
func (e *Error) Wrap(cause error) *Error {
	c := *e
	c.cause = cause
	return &c
}

func Bad(code string) *Error         { return &Error{Status: http.StatusBadRequest, Code: code} }
func NotFound(code string) *Error    { return &Error{Status: http.StatusNotFound, Code: code} }
func Conflict(code string) *Error    { return &Error{Status: http.StatusConflict, Code: code} }
func Forbidden(code string) *Error   { return &Error{Status: http.StatusForbidden, Code: code} }
func Unauth(code string) *Error      { return &Error{Status: http.StatusUnauthorized, Code: code} }
func TooMany(code string) *Error     { return &Error{Status: http.StatusTooManyRequests, Code: code} }
func Unavailable(code string) *Error { return &Error{Status: http.StatusBadGateway, Code: code} }

// CodeOf returns the client-visible code of an error, or "internal".
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "internal"
}
