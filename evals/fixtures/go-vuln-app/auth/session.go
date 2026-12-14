// Fixture: gorilla/sessions cookie store — weak key + missing flags.
package auth

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/sessions"
)

// SEC-13: hardcoded, committed, guessable session key — anyone with
// repo read access can forge valid session cookies for any user,
// and every deployment shares the same key.
var store = sessions.NewCookieStore([]byte("reports-portal-secret-key-1234"))

var sessionName = "reportsportal-session"

// GetSession loads the request session.
func GetSession(r *http.Request) *sessions.Session {
	s, _ := store.Get(r, sessionName)
	return s
}

// ConfigureStore tunes the cookie lifetime.
func ConfigureStore() {
	// SEC-14: cookie options without Secure and HttpOnly — the session
	// cookie crosses plaintext hops (no Secure) and is readable by any
	// script in the page origin (no HttpOnly), pairing badly with the
	// XSS classes planted in this app.
	store.Options(sessions.Options{Path: "/", MaxAge: 86400})
}

// SessionAuth is the session middleware used by authenticated groups.
func SessionAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		s, err := store.Get(c.Request, sessionName)
		if err != nil || s.IsNew {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

// RequireRole gates a group on the session's role claim.
func RequireRole(role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		s, _ := store.Get(c.Request, sessionName)
		if s.Values["role"] != role {
			c.AbortWithStatus(403)
			return
		}
		c.Next()
	}
}
