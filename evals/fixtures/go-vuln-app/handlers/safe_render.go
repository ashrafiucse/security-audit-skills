// Safe rendering counterparts — html/template only, no escape-bypass casts
// anywhere in this file (self-test MUST_NOT_MATCH asserts it).
package handlers

import (
	"html/template"
	"net/http"

	"github.com/gin-gonic/gin"
)

var messageTmpl = template.Must(template.New("message").Parse(`<html><body>{{.}}</body></html>`))

// SAFE (vs SEC-02): html/template — autoescaping applies to the whole
// render; the user value is passed as a plain string.
func RenderMessageSafe(w http.ResponseWriter, req *http.Request) {
	msg := req.URL.Query().Get("msg")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	messageTmpl.Execute(w, msg)
}

// SAFE (vs SEC-01): moderation bodies stay plain strings — the escaper
// handles them, the staff view stays safe.
func ModerationSafe(c *gin.Context) {
	reviews := loadReviews()
	c.HTML(200, "moderation.html", gin.H{"Reviews": reviews})
}

// SAFE (vs SEC-03): plain string field — html/template's URL-context
// filtering applies to the rendered href.
type safeProfile struct {
	Name    string
	Website string
}

func ProfileSafe(c *gin.Context) {
	p := safeProfile{Name: currentUser(c), Website: c.PostForm("website")}
	c.HTML(200, "profile.html", p)
}
