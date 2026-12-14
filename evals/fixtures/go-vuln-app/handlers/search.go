// Fixture: user search — SQL injection ground truth.
package handlers

import (
	"database/sql"
	"fmt"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

// Search looks up users by name.
func Search(c *gin.Context) {
	name := c.Query("q")

	// SEC-04: the query string is assembled with Sprintf and the user
	// value is spliced INTO the SQL text — a quote in `q` breaks out of
	// the literal (classic SQL injection; UNION/OR 1=1 all apply).
	q := fmt.Sprintf("SELECT id, name, email FROM users WHERE name = '%s'", name)
	rows, err := db.Query(q)
	if err != nil {
		c.String(500, "query failed")
		return
	}
	defer rows.Close()
	c.JSON(200, rows)
}
