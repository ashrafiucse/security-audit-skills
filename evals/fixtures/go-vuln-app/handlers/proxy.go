// Fixture: link preview — SSRF ground truth.
package handlers

import (
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
)

var fetcher = &http.Client{}

// FetchPreview pulls an arbitrary URL to build link previews.
func FetchPreview(c *gin.Context) {
	target := c.Query("url")

	// SEC-09: the request URL is fully user-controlled — internal ranges
	// (169.254.169.254 metadata, RFC1918 services, unix-socket style
	// file:// where transports allow) are all reachable, and the default
	// client follows redirects, defeating any registration-time check.
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		c.String(400, "bad url")
		return
	}
	resp, err := fetcher.Do(req)
	if err != nil {
		c.String(502, "fetch failed")
		return
	}
	defer resp.Body.Close()
	io.Copy(c.Writer, resp.Body)
}
