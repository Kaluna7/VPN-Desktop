package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash format: %q", hash)
	}
	ok, err := VerifyPassword(hash, "correct horse battery")
	if err != nil || !ok {
		t.Fatalf("correct password rejected: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(hash, "correct horse batterY")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ok {
		t.Fatal("wrong password accepted")
	}
	second, _ := HashPassword("correct horse battery")
	if hash == second {
		t.Fatal("hashes are not salted")
	}
}

func TestVerifyPasswordRejectsMalformedHash(t *testing.T) {
	if _, err := VerifyPassword("not-a-hash", "anything"); err == nil {
		t.Fatal("malformed hash accepted")
	}
}

func TestAccessTokenRoundTrip(t *testing.T) {
	issuer := NewTokenIssuer([]byte("secret-key-that-is-long-enough-32"), 15*time.Minute)
	token, ttl, err := issuer.Issue("user-1", "user")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if ttl != 900 {
		t.Fatalf("ttl = %d", ttl)
	}
	claims, err := issuer.Parse(token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if claims.Subject != "user-1" || claims.Role != "user" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	other := NewTokenIssuer([]byte("another-key-that-is-long-enough-32"), 15*time.Minute)
	if _, err := other.Parse(token); err == nil {
		t.Fatal("token verified with the wrong key")
	}
	if _, err := issuer.Parse(token + "x"); err == nil {
		t.Fatal("tampered token verified")
	}
}

func TestAccessTokenExpires(t *testing.T) {
	issuer := NewTokenIssuer([]byte("secret-key-that-is-long-enough-32"), -time.Minute)
	token, _, err := issuer.Issue("user-1", "user")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := issuer.Parse(token); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestOpaqueTokens(t *testing.T) {
	token, hash, err := NewOpaqueToken()
	if err != nil {
		t.Fatalf("opaque: %v", err)
	}
	if token == hash || len(hash) != 64 {
		t.Fatal("hash must be a 64 char digest of the token")
	}
	if HashToken(token) != hash {
		t.Fatal("hash is not deterministic")
	}
	first, _, _ := NewOpaqueToken()
	second, _, _ := NewOpaqueToken()
	if first == second {
		t.Fatal("opaque tokens are not random")
	}
	if len(first) < 40 {
		t.Fatalf("opaque token too short: %d", len(first))
	}
}
