// Fixture: text/template rendered to the browser — no autoescaping.
package handlers

import (
	"io"
	"net/http"
	ttemplate "text/template"
)

var pageTmpl = ttemplate.Must(ttemplate.New("page").Parse(`<html><body>{{.}}</body></html>`))

// RenderMessage echoes a message back as an HTML page.
func RenderMessage(w http.ResponseWriter, req *http.Request) {
	msg := req.URL.Query().Get("msg")

	// SEC-02: text/template has NO autoescaping — the result is written
	// to an HTTP response as text/html, so the query value is reflected
	// raw into the page (html/template is the escaped twin import).
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	pageTmpl.Execute(w, msg)
}

// RenderBanner is the same shape on a POST body.
func RenderBanner(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	pageTmpl.Execute(w, string(body))
}
