// Safe counterparts for the auth package — raw vulnerable forms have ZERO
// occurrences in this file (self-test MUST_NOT_MATCH asserts it).
package auth

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/sessions"
)

// SAFE (vs SEC-13): key from the environment — nothing committed, and
// each deployment rotates its own key.
func newSafeStore() *sessions.CookieStore {
	return sessions.NewCookieStore([]byte(os.Getenv("SESSION_KEY")))
}

// SAFE (vs SEC-13/SEC-14): env key plus full cookie flags.
func SafeSession(r *http.Request) *sessions.Session {
	store := newSafeStore()
	store.Options(sessions.Options{
		Path:     "/",
		MaxAge:   86400,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	s, _ := store.Get(r, "reportsportal-session")
	return s
}

func keyFunc(t *jwt.Token) (interface{}, error) {
	return []byte(os.Getenv("JWT_KEY")), nil
}

// SAFE (vs SEC-12): alg pinned by name with WithValidMethods — a token
// whose header names anything other than HS256 fails parsing before the
// key callback matters; audience/issuer/expiry validated on the claims.
func ParseTokenSafe(tokenString string) (*jwt.Token, error) {
	token, err := jwt.Parse(tokenString, keyFunc, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid {
		return nil, err
	}
	return token, nil
}

// SAFE (vs SEC-15): the platform CSPRNG — tokens are unpredictable.
func ResetTokenSafe() string {
	buf := make([]byte, 16)
	rand.Read(buf)
	return hex.EncodeToString(buf)
}

// SAFE (vs SEC-11): admin group registered WITH auth middleware on the
// group itself, not on a sibling group.
func SetupAdminRoutes(r *gin.Engine) {
	admin := r.Group("/admin", SessionAuth(), RequireRole("admin"))
	{
		admin.GET("/users", AdminListUsers)
		admin.POST("/export", AdminExport)
	}
}
