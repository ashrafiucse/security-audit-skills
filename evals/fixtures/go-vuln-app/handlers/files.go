// Fixture: report download — path traversal ground truth.
package handlers

import (
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
)

// DownloadReport serves a report data file by name.
func DownloadReport(c *gin.Context) {
	// SEC-07: raw route param joined into the served path — ../ walks
	// out of data/ (filepath.Join only cleans the RESULT, so repeated
	// ../ survives), and an absolute path replaces the prefix entirely.
	// No Clean, no prefix check, no allowlist.
	p := filepath.Join("data", c.Param("name"))
	http.ServeFile(c.Writer, c.Request, p)
}

// ReportDataFile reads a report's raw data for the API view.
func ReportDataFile(c *gin.Context) {
	// same traversal shape, different sink (os.Open on the joined path)
	p := filepath.Join("data", c.Param("name"))
	f, err := os.Open(p)
	if err != nil {
		c.String(404, "not found")
		return
	}
	defer f.Close()
	io.Copy(c.Writer, f)
}
