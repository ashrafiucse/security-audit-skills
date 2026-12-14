// Fixture: avatar upload — unsafe filename handling ground truth.
package handlers

import (
	"io"
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
)

// UploadAvatar saves an uploaded avatar into the uploads directory.
func UploadAvatar(c *gin.Context) {
	file, header, err := c.Request.FormFile("avatar")
	if err != nil {
		c.String(400, "no file")
		return
	}
	defer file.Close()

	// SEC-08: the client-controlled filename flows straight into the
	// on-disk path — no extension check and no basename normalization:
	// ../ in the name escapes uploads/, and .html/.svg become servable
	// content under the uploads origin (stored XSS by upload).
	dst, err := os.Create(filepath.Join("uploads", header.Filename))
	if err != nil {
		c.String(500, "write failed")
		return
	}
	defer dst.Close()
	io.Copy(dst, file)
	c.String(200, "stored "+header.Filename)
}
