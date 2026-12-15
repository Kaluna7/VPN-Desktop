package app

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
)

// Error is a domain error that maps directly onto an HTTP response.
type Error struct {
	Status  int
	Code    string
	Message string
	Field   string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func fail(status int, code, message, field string) *Error {
	return &Error{Status: status, Code: code, Message: message, Field: field}
}

func invalid(field, message string) *Error {
	return fail(http.StatusBadRequest, "validation_error", message, field)
}

func unauthorized(code, message string) *Error {
	return fail(http.StatusUnauthorized, code, message, "")
}

func forbidden(message string) *Error {
	return fail(http.StatusForbidden, "forbidden", message, "")
}

func notFound(message string) *Error {
	return fail(http.StatusNotFound, "not_found", message, "")
}

func conflict(code, message string) *Error {
	return fail(http.StatusConflict, code, message, "")
}

func gatewayUnavailable(message string) *Error {
	return fail(http.StatusServiceUnavailable, "gateway_unavailable", message, "")
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is not recoverable; stop rather than emit a weak id.
		panic(fmt.Sprintf("crypto/rand unavailable: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func newPresharedKey() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate preshared key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}
