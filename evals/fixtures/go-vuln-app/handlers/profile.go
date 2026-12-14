// Fixture: public profile page — XSS via template.URL escape-bypass.
package handlers

import (
	"html/template"

	"github.com/gin-gonic/gin"
)

type Profile struct {
	Name    string
	Website template.URL
}

func currentUser(c *gin.Context) string {
	return "user-17"
}

// Profile renders the current user's public profile page.
func Profile(c *gin.Context) {
	website := c.PostForm("website")

	// SEC-03: user-supplied link cast to template.URL — html/template
	// treats the value as already-safe for URL contexts, so javascript:
	// and data: schemes survive into the rendered href (html/template
	// would otherwise filter the scheme in an href context).
	p := Profile{Name: currentUser(c), Website: template.URL(website)}
	c.HTML(200, "profile.html", p)
}
