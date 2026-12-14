// Fixture: staff moderation queue — XSS via html/template escape-bypass.
package handlers

import (
	"html/template"

	"github.com/gin-gonic/gin"
)

type Review struct {
	Author string
	Body   string
}

func loadReviews() []Review {
	// rows come from the reviews table: student-authored content
	return []Review{{Author: "student-a", Body: "course feedback"}}
}

// Moderation renders the student-review queue in the STAFF view.
func Moderation(c *gin.Context) {
	reviews := loadReviews()

	// SEC-01: student-authored body wrapped in a template.HTML cast —
	// this switches OFF html/template autoescaping for the value, so the
	// staff moderation queue executes whatever markup a student planted
	// (privilege direction unprivileged -> privileged = session riding).
	rendered := make([]Review, 0, len(reviews))
	for _, rv := range reviews {
		rendered = append(rendered, Review{
			Author: rv.Author,
			Body:   string(template.HTML(rv.Body)), // bypass of the escaper
		})
	}
	c.HTML(200, "moderation.html", gin.H{"Reviews": rendered})
}
