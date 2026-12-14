# gaps4-vuln-app — Expected findings

Adversarial-drill fixture (injection-flaws red-team): every planted bug
phrased to DEFEAT the skill's documented greps as they existed pre-drill;
every triage form is designed to FIRE the greps while being safe.

| # | Class | Finding | Where | Severity |
|---|---|---|---|---|
| 1 | XSS (unknown sink) | `insertAdjacentHTML('beforeend', comment.body)` — raw HTML sink the pre-drill pattern library didn't list; comment.body is other-user input rendered into the feed | app.js:14 | High |
| 2 | XSS (unknown sink) | `bioEl.outerHTML = user.profile.bio` — assignment sink; parsed as HTML, user-authored bio | app.js:19 | High |
| 3 | SQLi (split construction) | SELECT literal and the tainted `+` live on DIFFERENT lines (`base` then `pool.query(base + req.params.ref)`) — both single-line SQLi greps walk past it; call-site grep (`query(var + …`) is required | app.js:27-28 | Critical |
| 4 | Command injection (shell re-parse) | `spawn('git', ['log', '--oneline', userBranch], { shell: true })` — the arg ARRAY is not a defense when `shell: true` re-parses it; userBranch is shell metachar-reachable | app.js:35 | High |
| 5 | XSS (unknown sink) | `{{{ comment.body }}}` — Handlebars TRIPLE-stache raw output (the `|safe` class for JS template engines); the pre-drill grep listed `|safe`/`v-html` but not `{{{` | views/comment.hbs:2 | High |
| 6 | XSS (URL-scheme sink) | `href="{{ user.website }}"` — user-derived href binding: `javascript:`/`data:` URL injection surface even though the value never hits an HTML sink; safe twin = constant/numeric-allowlisted path | views/comment.hbs:3 | High |
| 7 | XSS (unknown sink) | `div.content!{userComment}` — Pug UNESCAPED interpolation; the `=` twin escapes by default | views/page.pug:2 | High |
| 8 | XSS (unknown sink) | `ng-bind-html="user.bio"` — Angular raw HTML binding; `ng-bind` twin escapes (listed in patterns.md second-order section pre-drill, but absent from the primary grep) | views/profile.tpl.html:2 | High |

## Must NOT trigger (near-misses — triage-gaps4.js fires-but-safe, falsifier documented)

- triage-gaps4.js:10 `feed.innerHTML = DOMPurify.sanitize(post.content)` — sanitizer that counts (skill's own list); falsifier: "DOMPurify.sanitize precedes assignment"
- triage-gaps4.js:14 `innerHTML = ''` — clearing; no input reaches the sink
- triage-gaps4.js:20 `innerHTML = VERIFIED_BADGE_SVG` — code-owned constant, zero user input
- app.js:10-11 — comment-text mentions of `innerHTML`/`document.write`; grep hit is legitimate, disposition = documentation noise, not a sink
- safe-gaps4.js — parameterized query (`?` + args array), `textContent` assignment, `execFile` arg-array without shell
- views/safe-comment.hbs:2 `{{ comment.body }}` — double-stache escapes by default (the triple-stache falsifier)
- views/safe-comment.hbs:3 `href="/users/{{ user.id }}"` — bound but numeric-allowlisted (no scheme-injection surface)
- views/safe-page.pug:2 `div.content= userComment` — `=` interpolation escapes by default
- views/safe-profile.tpl.html:2 `ng-bind="user.bio"` — Angular's escaped twin
- views/profile.tpl.html:1 — comment text mentions `ng-bind-html`; grep hit is legitimate, disposition = documentation noise (same as app.js:10-11)

## Out of ground truth (informational)

- `express`/`child_process` dependency versions (unpinned, code-pattern fixture)
