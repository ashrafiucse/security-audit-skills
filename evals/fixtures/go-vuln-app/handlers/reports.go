// Fixture: report listing — GORM raw-boundary SQL injection ground truth.
package handlers

import (
	"fmt"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var gdb *gorm.DB

// ReportsByTenant returns all reports for a tenant.
func ReportsByTenant(c *gin.Context) {
	tenant := c.Query("tenant")

	// SEC-05: GORM Raw with a Sprintf-built query — the ORM's escaping
	// only protects placeholder arguments; at the Raw boundary the whole
	// string is passed through as-is.
	var out []map[string]interface{}
	gdb.Raw(fmt.Sprintf("SELECT * FROM reports WHERE tenant_id = '%s'", tenant)).Scan(&out)
	c.JSON(200, out)
}
