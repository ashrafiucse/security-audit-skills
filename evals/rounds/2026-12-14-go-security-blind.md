# Blind audit — go-vuln-app

## Summary
Gin (v1.9.1) web app ("reports portal") on Go 1.21 with database/sql, GORM, gorilla/sessions and golang-jwt/v5. Routing is grouped: `/health`+`/login` public, `/app` behind `SessionAuth()`, `/staff` behind `SessionAuth()+RequireRole("staff")`, and an `/admin` group mounted with NO middleware (authz gap). Surface includes user search, tenant reports, report conversion (exec), downloads/uploads, link preview (outbound fetch), profile/moderation rendering, and a reflective action dispatcher. Overall posture is poor: nearly every class in the go-security skill is present in its "opted out of the safe default" form — Sprintf SQL (database/sql and GORM Raw), template.HTML/URL casts, text/template to HTTP, `sh -c` exec, tainted filepath.Join, header.Filename to disk, user URL fetch, InsecureSkipVerify, unguarded admin group, unpinned jwt.Parse, hardcoded session key, missing cookie flags, and math/rand tokens.

### SEC-01: Stored XSS in staff moderation queue via template.HTML cast
- **Severity**: Critical
- **Where**: handlers/reviews.go:32
- **Evidence**: `Body:   string(template.HTML(rv.Body)), // bypass of the escaper` — html/template autoescaping is switched off for the student-authored review body, so markup planted by an unprivileged student executes in the staff (privileged) moderation view.
- **Falsifier ruled out**: `{{ .Body }}` in templates/moderation.html with a plain string field is SAFE (autoescape on) — checked templates/moderation.html; the bypass is only the Go-side cast, which is present here. Privilege direction unprivileged→staff = Critical per the skill's XSS table.
- **Fix**: Drop the cast — pass `rv.Body` as a plain `string` field and let `{{ .Body }}` autoescape.

### SEC-02: Reflected XSS via text/template rendered to HTTP response
- **Severity**: High
- **Where**: handlers/render.go:20 (RenderMessage, query param `msg`) and handlers/render.go:27 (RenderBanner, POST body)
- **Evidence**: `pageTmpl.Execute(w, msg)` with `Content-Type: text/html` set at render.go:19 — the file imports `ttemplate "text/template"` (render.go:7), which has NO autoescaping, so the request value is reflected raw into an HTML page.
- **Falsifier ruled out**: text/template for emails/CSV/config is fine — checked the writer: it writes to the `http.ResponseWriter` with `text/html` Content-Type, so the safe use does not apply.
- **Fix**: Switch the import to `html/template` (autoescaping on) and keep the same Execute call.

### SEC-03: XSS via template.URL cast of user-supplied website link
- **Severity**: High
- **Where**: handlers/profile.go:27 (cast) and handlers/profile.go:12 (`Website template.URL` field)
- **Evidence**: `Website: template.URL(website)` where `website := c.PostForm("website")` — the cast opts the value out of URL-context escaping, so `javascript:` and `data:` schemes survive into the rendered href.
- **Falsifier ruled out**: A plain string into an href is SAFE (html/template's URL context filter strips dangerous schemes) — the cast (and the struct field typed `template.URL`) is exactly the bypass; both forms are present.
- **Fix**: Type the field as plain `string` and drop the cast; validate the scheme (http/https) server-side before rendering.

### SEC-04: SQL injection in user search (Sprintf into db.Query)
- **Severity**: Critical
- **Where**: handlers/search.go:20 (construction) → handlers/search.go:21 (`db.Query(q)`)
- **Evidence**: `q := fmt.Sprintf("SELECT id, name, email FROM users WHERE name = '%s'", name)` with `name := c.Query("q")` — the user value is spliced into the SQL text, so a quote in `q` breaks out of the literal (UNION / OR 1=1 apply).
- **Falsifier ruled out**: `db.Query("... WHERE name = ?", name)` binds the value as an argument (the safe_handlers.go:17 twin does exactly this) — here the split-construction form (Sprintf then `db.Query(q)`) defeats the placeholder check; no binding present.
- **Fix**: `db.Query("SELECT id, name, email FROM users WHERE name = ?", name)` — placeholder binding.

### SEC-05: SQL injection at GORM Raw boundary (Sprintf into .Raw)
- **Severity**: Critical
- **Where**: handlers/reports.go:21
- **Evidence**: `gdb.Raw(fmt.Sprintf("SELECT * FROM reports WHERE tenant_id = '%s'", tenant)).Scan(&out)` — GORM's escaping only protects placeholder arguments; at the Raw boundary the whole Sprintf-built string passes through, so `c.Query("tenant")` injects SQL.
- **Falsifier ruled out**: `gdb.Raw("SELECT ... WHERE tenant_id = ?", tenant)` (safe_handlers.go:26 twin) binds the tenant — here the query text itself is built from user input, no placeholder present.
- **Fix**: `gdb.Raw("SELECT * FROM reports WHERE tenant_id = ?", tenant).Scan(&out)` — or GORM query-builder methods.

### SEC-06: OS command injection via `sh -c` with Sprintf-built script
- **Severity**: Critical
- **Where**: handlers/convert.go:19
- **Evidence**: `out, err := exec.Command("sh", "-c", script).CombinedOutput()` where `script := fmt.Sprintf("libreoffice --headless --convert-to pdf %s", src)` and `src := c.PostForm("path")` — the shell re-parses the whole line, so `;`, backticks and `$()` in `path` execute as command syntax.
- **Falsifier ruled out**: `exec.Command(bin, arg1, arg2)` argv-array with user values as separate elements is the safe twin (safe_handlers.go:43 does it) — no shell runs there; here a shell is invoked and the user value is inside the shell string, not a separate argv element. (Also not all-constant: `src` is user input.)
- **Fix**: `exec.Command("libreoffice", "--headless", "--convert-to", "pdf", src).CombinedOutput()` — argv array.

### SEC-07: Path traversal via tainted filepath.Join into ServeFile / os.Open
- **Severity**: High
- **Where**: handlers/files.go:19-20 (`http.ServeFile`) and handlers/files.go:26-27 (`os.Open`)
- **Evidence**: `p := filepath.Join("data", c.Param("name"))` then `http.ServeFile(c.Writer, c.Request, p)` — filepath.Join cleans the RESULT only, so repeated `../` survives and an absolute second argument replaces the `data/` prefix entirely; ServeFile's own `..` rejection inspects `r.URL.Path`, not this argument.
- **Falsifier ruled out**: Rooted Clean + prefix check (`filepath.Clean("/"+name)` then `strings.HasPrefix(full, "data/")`, the safe_handlers.go:52-60 twin) — no Clean, no prefix check, no allowlist exists in files.go. Not constant paths: `c.Param("name")` is user input.
- **Fix**: `clean := filepath.Clean("/"+c.Param("name")); full := filepath.Join("data", clean); if !strings.HasPrefix(full, "data/") { 403 }` before any file call.

### SEC-08: Upload traversal + stored-XSS-by-upload via header.Filename to os.Create
- **Severity**: High
- **Where**: handlers/upload.go:25
- **Evidence**: `dst, err := os.Create(filepath.Join("uploads", header.Filename))` — the client controls the entire filename (directories, extension): `../` escapes uploads/, and `.html`/`.svg` names become servable content under the uploads origin.
- **Falsifier ruled out**: `filepath.Base(header.Filename)` + extension allowlist before the write (safe_handlers.go:74-80 twin) — no Base, no extension check; content-type sniffing is absent too and would not count as an extension check anyway.
- **Fix**: `base := filepath.Base(header.Filename)` plus an extension allowlist map (`.png/.jpg/.jpeg/.webp`) before `os.Create(filepath.Join("uploads", base))`.

### SEC-09: SSRF — user-controlled URL into http.NewRequest with default client
- **Severity**: High
- **Where**: handlers/proxy.go:21
- **Evidence**: `req, err := http.NewRequest("GET", target, nil)` where `target := c.Query("url")` and the shared `fetcher = &http.Client{}` follows redirects — internal ranges (169.254.169.254 metadata, RFC1918) are reachable and the response body is copied to the client.
- **Falsifier ruled out**: Parsed URL + scheme/host allowlist + pinned client (safe_handlers.go:91-101 twin) or a fully constant URL — none present; the URL is taken verbatim from the query string.
- **Fix**: `url.Parse`, require `https`, check host against an allowlist (and block private/link-local ranges) at fetch time, and use a pinned non-redirecting client.

### SEC-10: TLS certificate verification disabled on internal HTTP client
- **Severity**: High
- **Where**: handlers/client.go:18
- **Evidence**: `TLSClientConfig: &tls.Config{InsecureSkipVerify: true}` on the `insecureClient` transport (client.go:12), used by `FetchInternal` (client.go:23) — MITM on any hop through this client is undetectable; MinVersion is also unset (no explicit TLS 1.2 floor).
- **Falsifier ruled out**: `tls.Config{MinVersion: tls.VersionTLS12}` with verification on (safe_client.go:14 twin) — this is the explicit opt-out of verification, not a weak-floor-only case.
- **Fix**: `TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}` and remove `InsecureSkipVerify`.

### SEC-11: Unauthenticated admin route group (gin middleware gap)
- **Severity**: Critical
- **Where**: main.go:36 (`r.Group("/admin")` with no middleware) mounting main.go:38-39
- **Evidence**: `admin := r.Group("/admin")` — gin middleware is per-group; sibling groups carry `SessionAuth()` (main.go:21) and `RequireRole("staff")` (main.go:28) but the admin group carries nothing, so `/admin/users` and `/admin/export` are reachable unauthenticated.
- **Falsifier ruled out**: Gin has no global middleware chain to inherit — verified `gin.Default()` only adds Logger+Recovery; the guarded twin is `r.Group("/admin", SessionAuth(), RequireRole("admin"))` (safe_auth.go:61). No in-handler auth check exists in the admin handlers either.
- **Fix**: `admin := r.Group("/admin", auth.SessionAuth(), auth.RequireRole("admin"))`.

### SEC-12: JWT alg confusion — jwt.Parse without WithValidMethods
- **Severity**: High
- **Where**: auth/jwt.go:18
- **Evidence**: `token, err := jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) { return jwtSecret, nil })` — no `jwt.WithValidMethods(...)` option, so the parser accepts every alg the library knows: an RS256 token verifies against the shared HMAC secret (public key used as HMAC key), letting anyone mint tokens; claims are also trusted without audience/issuer/expiry validation (jwt.go:24-26).
- **Falsifier ruled out**: Parse carrying `jwt.WithValidMethods([]string{"HS256"})` (safe_auth.go:44 twin) — absent here; only the bare keyFunc form is used.
- **Fix**: `jwt.Parse(tokenString, keyFunc, jwt.WithValidMethods([]string{"HS256"}))` plus aud/iss/exp validation on the claims.

### SEC-13: Hardcoded gorilla/sessions cookie-store key
- **Severity**: Critical
- **Where**: auth/session.go:14
- **Evidence**: `var store = sessions.NewCookieStore([]byte("reports-portal-secret-key-1234"))` — a committed, deployment-shared literal: anyone with repo read can forge valid session cookies (including the `role` value RequireRole checks) for any user. (Cross-cite: secrets-detection hardcoded-literal row.)
- **Falsifier ruled out**: Key from env/KMS (`[]byte(os.Getenv("SESSION_KEY"))`, safe_auth.go:19 twin) — the key is a raw source literal, not externalized.
- **Fix**: `sessions.NewCookieStore([]byte(os.Getenv("SESSION_KEY")))` with a per-deployment rotated secret.

### SEC-14: Session cookie options without Secure and HttpOnly
- **Severity**: Medium
- **Where**: auth/session.go:30
- **Evidence**: `store.Options(sessions.Options{Path: "/", MaxAge: 86400})` — no `Secure: true` (cookie crosses plaintext hops) and no `HttpOnly: true` (readable by scripts, pairing with the SEC-01/02/03 XSS classes).
- **Falsifier ruled out**: The full-flag twin `Secure: true, HttpOnly: true, SameSite: Lax` (safe_auth.go:25-31) — only Path/MaxAge are set here.
- **Fix**: `store.Options(sessions.Options{Path: "/", MaxAge: 86400, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})`.

### SEC-15: Predictable math/rand tokens for password reset and CSRF
- **Severity**: High
- **Where**: auth/token.go:14 (`rand.Int63()` for reset token) and auth/token.go:20 (CSRF token), import at auth/token.go:6
- **Evidence**: `n := rand.Int63()` under `"math/rand"` — deterministic, seedable, never a CSPRNG; reset-token prediction is account takeover via password reset.
- **Falsifier ruled out**: `crypto/rand` + `rand.Read(buf)` (safe_auth.go ResetTokenSafe twin) — checked the import: the file imports `"math/rand"`, not crypto/rand.
- **Fix**: `buf := make([]byte, 16); crypto_rand.Read(buf); return hex.EncodeToString(buf)` (import `"crypto/rand"`).

### SEC-16: Reflective method dispatch on user-supplied action name
- **Severity**: High
- **Where**: handlers/dispatch.go:32
- **Evidence**: `m := reflect.ValueOf(Actions{}).MethodByName(req.Action)` where `req.Action` comes from `json.Unmarshal(c.Request.Body, &req)` (dispatch.go:24) — every exported method on Actions becomes callable API surface, including helpers never meant to be routes; no allowlist in between.
- **Falsifier ruled out**: Fixed dispatch map `map[string]func` (safe_handlers.go `actions` map twin) or an allowlist before the lookup — the MethodByName call is on the raw request field with no intermediate check. (json.Unmarshal itself is only a census; the finding is the unmarshaled `Action` reaching reflect.)
- **Fix**: Replace with a `map[string]func(json.RawMessage)(interface{}, error)` dispatch table and look the action up in the map.

## Not flagged (near-misses triaged)
- handlers/safe_handlers.go:17 `db.Query("SELECT ... WHERE name = ?", name)` — placeholder binding; the falsifier for SEC-04, not a finding.
- handlers/safe_handlers.go:26 `gdb.Raw("SELECT ... WHERE tenant_id = ?", tenant)` — bound placeholder at the Raw boundary; falsifier for SEC-05.
- handlers/safe_handlers.go:43 `exec.Command("libreoffice", "--headless", ...)` — argv array, no shell, user value as a separate element; falsifier for SEC-06 (argument injection could remain for flag-shaped values, but that's not the planted class and `--`-style trailing args are past the flag positions).
- handlers/safe_handlers.go:52-60 `filepath.Clean("/"+name)` + `strings.HasPrefix(full, "data/")` — rooted Clean + prefix check; falsifier for SEC-07.
- handlers/safe_handlers.go:74-80 `filepath.Base(header.Filename)` + `avatarExts` allowlist; falsifier for SEC-08.
- handlers/safe_handlers.go:91-107 `url.Parse` + scheme/host allowlist + `safeClient`; falsifier for SEC-09.
- handlers/client.go safe counterpart safe_client.go:14 `MinVersion: tls.VersionTLS12`, no InsecureSkipVerify; falsifier for SEC-10.
- main.go:21,28 — `/app` and `/staff` groups DO carry middleware; guarded by census comparison, so only the `/admin` group is the finding.
- auth/safe_auth.go:61-64 `r.Group("/admin", SessionAuth(), RequireRole("admin"))` — guarded twin; falsifier for SEC-11.
- auth/safe_auth.go:44 `jwt.Parse(..., jwt.WithValidMethods([]string{"HS256"}))` — alg pinned; falsifier for SEC-12.
- auth/safe_auth.go:19 `NewCookieStore([]byte(os.Getenv("SESSION_KEY")))` — env key; falsifier for SEC-13.
- auth/safe_auth.go:25-31 full cookie flags (Secure/HttpOnly/SameSite); falsifier for SEC-14.
- auth/safe_auth.go ResetTokenSafe uses `"crypto/rand"` + `rand.Read(buf)`; falsifier for SEC-15.
- handlers/safe_handlers.go `actions` dispatch map + InvokeSafe; falsifier for SEC-16.
- handlers/safe_handlers.go:126 and dispatch.go:24 `json.Unmarshal` — census only; unmarshaling into a request DTO is not a finding unless a field reaches an exec/query/path sink (only SEC-16's `Action`→MethodByName combination is).
- handlers/reviews.go:8 / handlers/profile.go `Author`/`Name` plain string fields rendered via `{{ .Field }}` in templates/moderation.html / profile.html — autoescape ON, safe form.
- handlers/render.go RenderBanner/RenderMessage only flagged once (SEC-02); two sink lines, one class.
- handlers/files.go:26-27 `ReportDataFile` — same traversal class as SEC-07; dispositioned as part of SEC-07 rather than a separate finding (not "safe", just not double-counted).
- go.mod dependency versions — dependency CVEs belong to dependency-vulns/cve-research skills; not assessed here.
