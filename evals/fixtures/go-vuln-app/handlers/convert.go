// Fixture: report conversion — OS command injection ground truth.
package handlers

import (
	"fmt"
	"os/exec"

	"github.com/gin-gonic/gin"
)

// ConvertReport shells out to convert an uploaded report to PDF.
func ConvertReport(c *gin.Context) {
	src := c.PostForm("path")

	// SEC-06: a shell string assembled with Sprintf and handed to
	// `sh -c` — the shell re-parses the whole line, so user input
	// becomes command syntax (`; rm -rf`, backticks, $() all fire).
	script := fmt.Sprintf("libreoffice --headless --convert-to pdf %s", src)
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		c.String(500, string(out))
		return
	}
	c.String(200, string(out))
}
