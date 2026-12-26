package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/state"
)

const (
	CookieName       = "daepulse_session"
	SessionMaxAgeSec = 30 * 24 * 3600
	pbkdf2Iterations = 200_000
	placeholderToken = "change-me-to-a-long-random-token"
)

func IsTokenConfigured(token string) bool {
	return len(token) >= 12 && token != placeholderToken
}

func HashPassword(password string) (saltHex, hashHex string, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(salt), hex.EncodeToString(dk), nil
}

func VerifyPassword(password, saltHex, expectedHashHex string) bool {
	if password == "" || saltHex == "" || expectedHashHex == "" {
		return false
	}
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(expectedHashHex)
	if err != nil {
		return false
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(dk, expected) == 1
}

func signPayload(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func CreateSessionValue(secret string, now time.Time) string {
	exp := strconv.FormatInt(now.Add(SessionMaxAgeSec*time.Second).Unix(), 10)
	sig := signPayload(secret, exp)
	return exp + "." + sig
}

func VerifySessionValue(secret, cookieVal string, now time.Time) bool {
	if secret == "" || cookieVal == "" {
		return false
	}
	parts := strings.SplitN(cookieVal, ".", 2)
	if len(parts) != 2 {
		return false
	}
	expSec, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now.Unix() > expSec {
		return false
	}
	expected := signPayload(secret, parts[0])
	return subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expected)) == 1
}

func SetSessionCookie(w http.ResponseWriter, secret string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    CreateSessionValue(secret, time.Now()),
		Path:     "/",
		MaxAge:   SessionMaxAgeSec,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
}

func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func VerifyBearerHeader(expectedToken, authHeader string) bool {
	if !IsTokenConfigured(expectedToken) || authHeader == "" {
		return false
	}
	parts := strings.SplitN(strings.TrimSpace(authHeader), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	provided := strings.TrimSpace(parts[1])
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expectedToken), []byte(provided)) == 1
}

// Token sessions expire when either the role credential or the installation secret changes.
func TokenSessionKey(secret, role, token string) string {
	if secret == "" || !IsTokenConfigured(token) {
		return ""
	}
	return signPayload(secret, role+"\x00"+token)
}

func IsAuthorized(r *http.Request, st state.AppState, configToken string) bool {
	if st.SetupCompleted && st.AuthMode == "lan_open" {
		return true
	}
	if c, err := r.Cookie(CookieName); err == nil {
		if VerifySessionValue(st.SessionSecret, c.Value, time.Now()) || VerifySessionValue(TokenSessionKey(st.SessionSecret, "admin", configToken), c.Value, time.Now()) {
			return true
		}
	}
	if VerifyBearerHeader(configToken, r.Header.Get("Authorization")) {
		return true
	}
	return false
}

func ClientIP(r *http.Request) string {
	ra := r.RemoteAddr
	if idx := strings.LastIndex(ra, ":"); idx > 0 {
		ra = ra[:idx]
	}
	return strings.Trim(ra, "[]")
}

func ValidateNewPassword(pw string) error {
	if len(strings.TrimSpace(pw)) < 4 {
		return fmt.Errorf("password must be at least 4 characters")
	}
	return nil
}
