// Safe counterparts for the handlers package — every raw vulnerable form
// has ZERO occurrences in this file (self-test MUST_NOT_MATCH asserts it).
package handlers

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
)

// SAFE (vs SEC-04): placeholder binding — the value is passed as an
// argument, never spliced into the SQL text.
func SearchSafe(c *gin.Context) {
	name := c.Query("q")
	rows, err := db.Query("SELECT id, name, email FROM users WHERE name = ?", name)
	if err != nil {
		c.String(500, "query failed")
		return
	}
	defer rows.Close()
	c.JSON(200, rows)
}

// SAFE (vs SEC-05): fixed query text at the GORM raw boundary — the
// tenant is bound as a placeholder argument.
func ReportsByTenantSafe(c *gin.Context) {
	tenant := c.Query("tenant")
	var out []map[string]interface{}
	gdb.Raw("SELECT * FROM reports WHERE tenant_id = ?", tenant).Scan(&out)
	c.JSON(200, out)
}

// SAFE (vs SEC-06): argument array — no shell between the app and argv,
// every user value is a single argv element.
func ConvertReportSafe(c *gin.Context) {
	src := c.PostForm("path")
	out, err := exec.Command("libreoffice", "--headless", "--convert-to", "pdf", src).CombinedOutput()
	if err != nil {
		c.String(500, string(out))
		return
	}
	c.String(200, string(out))
}

// SAFE (vs SEC-07): cleaned path plus prefix check before serving —
// traversal segments cannot survive the rooted Clean.
func DownloadReportSafe(c *gin.Context) {
	clean := filepath.Clean("/" + c.Param("name"))
	full := filepath.Join("data", clean)
	if !strings.HasPrefix(full, "data/") {
		c.String(403, "outside data dir")
		return
	}
	http.ServeFile(c.Writer, c.Request, full)
}

// SAFE (vs SEC-08): basename normalization plus an extension allowlist
// before the disk write.
var avatarExts = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".webp": true}

func UploadAvatarSafe(c *gin.Context) {
	file, header, err := c.Request.FormFile("avatar")
	if err != nil {
		c.String(400, "no file")
		return
	}
	defer file.Close()

	base := filepath.Base(header.Filename)
	if !avatarExts[strings.ToLower(filepath.Ext(base))] {
		c.String(400, "extension not allowed")
		return
	}
	dst, err := os.Create(filepath.Join("uploads", base))
	if err != nil {
		c.String(500, "write failed")
		return
	}
	defer dst.Close()
	c.String(200, "stored "+base)
}

// SAFE (vs SEC-09): parsed URL, scheme + host allowlist, and the pinned
// verified transport from safe_client.go — user-chosen hosts never reach
// the dialer.
var allowedPreviewHosts = map[string]bool{"cdn.example-fake.com": true}

func FetchPreviewSafe(c *gin.Context) {
	target := c.Query("url")
	u, err := url.Parse(target)
	if err != nil {
		c.String(400, "bad url")
		return
	}
	if u.Scheme != "https" || !allowedPreviewHosts[u.Host] {
		c.String(403, "host not allowed")
		return
	}
	resp, err := safeClient.Get(u.String())
	if err != nil {
		c.String(502, "fetch failed")
		return
	}
	defer resp.Body.Close()
	c.Status(200)
}

// SAFE (vs SEC-16): fixed dispatch map — the request can only name an
// action that exists in this table; no dynamic method lookup on user input.
var actions = map[string]func(json.RawMessage) (interface{}, error){
	"summarize": summarizeAction,
	"archive":   archiveAction,
}

func summarizeAction(args json.RawMessage) (interface{}, error) { return "ok", nil }
func archiveAction(args json.RawMessage) (interface{}, error)   { return "ok", nil }

func InvokeSafe(c *gin.Context) {
	var req DispatchRequest
	if err := json.Unmarshal(c.Request.Body, &req); err != nil {
		c.String(400, "bad body")
		return
	}
	fn, ok := actions[req.Action]
	if !ok {
		c.String(404, "unknown action")
		return
	}
	out, err := fn(req.Args)
	if err != nil {
		c.String(500, "action failed")
		return
	}
	c.JSON(200, out)
}
