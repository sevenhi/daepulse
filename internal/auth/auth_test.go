package auth

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/state"
)

func TestPasswordHashAndVerify(t *testing.T) {
	salt, hash, err := HashPassword("my-pass-123")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if !VerifyPassword("my-pass-123", salt, hash) {
		t.Fatal("expected valid password to verify")
	}
	if VerifyPassword("wrong-pass", salt, hash) {
		t.Fatal("expected wrong password to fail")
	}
}

func TestSessionCookieSignAndExpiry(t *testing.T) {
	now := time.Now()
	val := CreateSessionValue("secret-key", now)
	if !VerifySessionValue("secret-key", val, now.Add(time.Hour)) {
		t.Fatal("expected valid cookie")
	}
	if VerifySessionValue("other-key", val, now) {
		t.Fatal("expected wrong secret to fail")
	}
	if VerifySessionValue("secret-key", val, now.Add(SessionMaxAgeSec*time.Second+time.Minute)) {
		t.Fatal("expected expired cookie to fail")
	}
}

func TestIsAuthorizedModes(t *testing.T) {
	st := state.AppState{SetupCompleted: true, AuthMode: "lan_open", SessionSecret: "sec"}
	req := httptest.NewRequest("GET", "/api/settings", nil)
	if !IsAuthorized(req, st, "") {
		t.Fatal("expected lan_open to authorize")
	}
	st.AuthMode = "password"
	if IsAuthorized(req, st, "change-me-to-a-long-random-token") {
		t.Fatal("expected placeholder token not to authorize")
	}
	req.Header.Set("Authorization", "Bearer valid-random-token-123456")
	if !IsAuthorized(req, st, "valid-random-token-123456") {
		t.Fatal("expected valid Bearer token to authorize")
	}
}
