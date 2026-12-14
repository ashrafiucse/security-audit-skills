// Fixture: token generation — predictable math/rand output.
package auth

import (
	"fmt"
	"math/rand"
)

// ResetToken mints a password-reset token.
func ResetToken() string {
	// SEC-15: math/rand is deterministic (fixed sequence until seeded,
	// and never cryptographically safe) — reset tokens are predictable,
	// so guessing a victim's token is a reset-account takeover.
	n := rand.Int63()
	return fmt.Sprintf("%x", n)
}

// CSRFToken mints a CSRF token — same predictable source.
func CSRFToken() string {
	return fmt.Sprintf("%x", rand.Int63())
}
