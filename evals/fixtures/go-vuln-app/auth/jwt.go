// Fixture: JWT session tokens — algorithm confusion ground truth.
package auth

import (
	"os"

	"github.com/golang-jwt/jwt/v5"
)

var jwtSecret = []byte(os.Getenv("JWT_KEY"))

// ParseToken validates a session JWT taken from a cookie.
func ParseToken(tokenString string) (*jwt.Token, error) {
	// SEC-12: no ValidMethods option — the parser accepts every alg the
	// library knows. A token signed RS256 verifies against the shared
	// HMAC secret used as the key (alg confusion): the public RSA key
	// becomes forgeable knowledge, so anyone can mint admin claims.
	token, err := jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		return jwtSecret, nil
	})
	if err != nil || !token.Valid {
		return nil, err
	}

	// claims are trusted as-is: no audience, no issuer, no expiry
	// validation on the resulting MapClaims before authorizing
	return token, nil
}
