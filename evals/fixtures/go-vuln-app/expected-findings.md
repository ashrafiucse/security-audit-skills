# go-vuln-app — Expected findings

Gin web app (handlers/, auth/, templates/). Safe counterparts live in
`handlers/safe_handlers.go`, `handlers/safe_render.go`,
`handlers/safe_client.go`, `auth/safe_auth.go` — raw vulnerable forms have
ZERO occurrences there (CI asserts it via selftest MUST_NOT_MATCH rules).

| # | Category | Where | Severity |
|---|---|---|---|
| 1 | XSS via html/template escape-bypass — student-authored review body wrapped in `template.HTML` cast and rendered in the STAFF moderation view (privilege direction unprivileged→privileged = session riding) | handlers/reviews.go:32 | Critical |
| 2 | text/template (no autoescaping) rendered to the browser as text/html — reflected XSS via `?msg=` | handlers/render.go:7, 21 | High |
| 3 | `template.URL` cast on user-supplied website link — html/template trusts it in the href context, so javascript:/data: schemes survive | handlers/profile.go:27 | High |
| 4 | SQL injection — query string assembled with Sprintf, user value spliced into the SQL text, passed to db.Query | handlers/search.go:20-21 | Critical |
| 5 | SQL injection — GORM `Raw` boundary with a Sprintf-built query (ORM escaping only protects placeholder args) | handlers/reports.go:21 | Critical |
| 6 | OS command injection — Sprintf-assembled shell string handed to `exec.Command("sh", "-c", ...)` | handlers/convert.go:19 | Critical |
| 7 | Path traversal — route param joined into the served/opened path (`../` walks out of data/; no Clean, no prefix check) | handlers/files.go:19-20, 26-27 | High |
| 8 | Unsafe upload — client-controlled `header.Filename` flows into os.Create path with no extension check / basename normalization (traversal + servable .html/.svg) | handlers/upload.go:25 | High |
| 9 | SSRF — fully user-controlled URL into `http.NewRequest` with the default redirect-following client | handlers/proxy.go:21 | High |
| 10 | TLS verification disabled — `InsecureSkipVerify: true` transport; no MinVersion floor pinned | handlers/client.go:18 | High |
| 11 | Admin route group registered WITHOUT auth middleware (compare /app and /staff groups) — unauthenticated admin: user listing + export | main.go:36 | Critical |
| 12 | JWT parsed without `ValidMethods` (alg confusion: RS256 token verifies against the shared HMAC secret) + claims trusted without audience/issuer/expiry checks | auth/jwt.go:18 | High |
| 13 | Hardcoded gorilla/sessions cookie-store key — committed and shared across deployments; anyone with repo read can forge session cookies | auth/session.go:14 | Critical |
| 14 | Session cookie options without Secure/HttpOnly | auth/session.go:30 | Medium |
| 15 | math/rand for password-reset/CSRF tokens — deterministic, predictable | auth/token.go:6, 14 | High |
| 16 | Reflective method dispatch on user-supplied action name — every exported method on Actions is callable via the API | handlers/dispatch.go:32 | High |

## Must NOT trigger (near-misses — safe-counterpart files)

- `db.Query("SELECT id, name, email FROM users WHERE name = ?", name)` — handlers/safe_handlers.go:21 — placeholder binding; the arg-array form is the falsifier for row 4
- `gdb.Raw("SELECT * FROM reports WHERE tenant_id = ?", tenant)` — handlers/safe_handlers.go:35 — fixed query text at the raw boundary (falsifier for row 5)
- `exec.Command("libreoffice", "--headless", "--convert-to", "pdf", src)` — handlers/safe_handlers.go:43 — argument array, no shell re-parse; the `exec.Command(` census grep hits it BY DESIGN (falsifier for row 6)
- `filepath.Clean("/" + c.Param(...))` + `strings.HasPrefix(full, "data/")` before serving — handlers/safe_handlers.go:53-55 — the `filepath.Join(` and `http.ServeFile(` census greps hit the safe file BY DESIGN (falsifier for row 7)
- `filepath.Base(header.Filename)` + extension allowlist before `os.Create` — handlers/safe_handlers.go:75, 80 — the `header.Filename` census grep hits it BY DESIGN (falsifier for row 8)
- `url.Parse` + scheme/host allowlist + `safeClient.Get(u.String())` — handlers/safe_handlers.go:96, 101, 105 (falsifier for row 9)
- `tls.Config{MinVersion: tls.VersionTLS12}` — handlers/safe_client.go:15 (falsifier for row 10)
- `r.Group("/admin", SessionAuth(), RequireRole("admin"))` — auth/safe_auth.go:61 — middleware on the group itself (falsifier for row 11)
- `jwt.Parse(tokenString, keyFunc, jwt.WithValidMethods([]string{"HS256"}))` — auth/safe_auth.go:44 — alg pinned; the `jwt.Parse(` census grep hits it BY DESIGN (falsifier for row 12)
- `sessions.NewCookieStore([]byte(os.Getenv("SESSION_KEY")))` — auth/safe_auth.go:19 (falsifier for row 13)
- full cookie options `Secure: true, HttpOnly: true, SameSite: Lax` — auth/safe_auth.go:25-30 (falsifier for row 14)
- `crypto/rand` import + `rand.Read(buf)` — auth/safe_auth.go:6, 54 (falsifier for row 15)
- fixed dispatch map `actions[req.Action]` — handlers/safe_handlers.go:130 (falsifier for row 16); `json.Unmarshal` into the struct is a census near-miss on BOTH sides — the unmarshal itself is not the vuln
- `{{ .Author }}` / `{{ .Body }}` in templates/moderation.html:9 — html/template escaped output; the template is NOT the vuln, the handler-side cast (row 1) is
- html/template import + plain-string render — handlers/safe_render.go:6, 19 (falsifier for row 2)
- plain-string `Website` field rendered into the href — handlers/safe_render.go:37 (falsifier for row 3)

## Informational exclusions (do NOT count as ground truth)

- go.mod dependency versions (gin v1.9.1, gorilla/sessions v1.2.1, golang-jwt/v5 v5.2.1, sqlx v1.3.5, gorm v1.25.1) — OSV lookups are network-dependent; this fixture's ground truth is code patterns
- `gin.Default()` / `r.Run(":8080")` — release-mode and bind-address notes belong to config-hardening, not this fixture's rows
