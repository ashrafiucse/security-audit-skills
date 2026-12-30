#!/usr/bin/env python3
"""validate_report.py - validate a SECURITY-AUDIT.md report against the audit contract.

This complements scripts/score_audit.py: the scorer compares a report with a
fixture's ground truth, while this validator checks the report's own contract
and source grounding for any audited repository.

Checks:
  1. Required report sections are present exactly once.
  2. Findings have unique SEC-NNN ids, valid severity, required fields
     (Where, CWE, Evidence, Falsifier, Impact, Fix, References), a real CWE id,
     and summary severity counts that match the findings.
  3. With --repo, every Where citation resolves to a regular file inside the
     repository, is not a symlink escape, and its line range is within the file
     (file:- anchors are allowed for file-level/absence findings).
  4. Coverage-matrix cells are dispositioned (✅ / 🟢 / ⬜ / n/a); ✅ cells cite
     an existing SEC id; 🟢 cells name a control; ⬜ cells are named under
     "Not assessed".
  5. Census receipts have integer counts, dispositioned <= hits, and the report
     header says INCOMPLETE when dispositioned < hits.
  6. High-confidence secret values are not copied into the report (cite
     path:line + kind + short non-secret prefix instead).

Usage:
    python3 validate_report.py [--repo DIR] [--skip-secret-scan] SECURITY-AUDIT.md
    python3 validate_report.py --selftest

Exit status: 0 valid, 1 violations, 2 usage/read error.
"""
import argparse
import re
import sys
import tempfile
from pathlib import Path

REQUIRED_SECTIONS = [
    ("Stack", "stack"),
    ("Summary", "summary"),
    ("Findings", "findings"),
    ("Coverage matrix", "coverage matrix"),
    ("Not assessed", "not assessed"),
    ("False positives dispositioned", "false positives"),
    ("Census receipts", "census receipts"),
    ("Recommended fix order", "recommended fix order"),
]

REQUIRED_FIELDS = [
    "Where", "CWE", "Evidence", "Falsifier", "Impact", "Fix", "References",
]
OPTIONAL_FIELDS = ["Holds if", "Needs verification", "Notes"]

# Same citation file shape as scripts/score_audit.py.
FILE_RE = r"[\w./-]*\.[A-Za-z0-9]+|Gemfile|Dockerfile|Procfile|Jenkinsfile|Makefile"
LINE_CITE_RE = re.compile(rf"(?<![\w./-])({FILE_RE}):(\d+)(?:-(\d+))?")
FILE_ANCHOR_RE = re.compile(rf"(?<![\w./-])({FILE_RE}):-")
FINDING_HDR_RE = re.compile(
    r"^###\s+(SEC-\d+)\s*:\s*(.*?)\s*[—–-]\s*(CRITICAL|HIGH|MEDIUM|LOW)\s*$",
    re.I | re.M,
)
H2_RE = re.compile(r"^##\s+(.+?)\s*$", re.M)
FIELD_RE = re.compile(r"^\s*-\s+\*\*([^*]+):\*\*\s*(.*)$", re.M)
SEVERITIES = ("critical", "high", "medium", "low")

# High-confidence secret shapes (keep in sync with
# skills/secrets-detection/references/patterns.txt; noisy generic assignments
# are intentionally excluded so explanatory prose does not trip the gate).
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82,})\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b")),
    ("Anthropic key", re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b")),
    ("OpenAI key", re.compile(
        r"\bsk-[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("GitLab token", re.compile(r"\bglpat-[0-9a-zA-Z_\-]{20,}\b")),
    ("Datadog key", re.compile(r"\bdop_v1_[a-f0-9]{64}\b")),
    ("Private key block", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("JWT", re.compile(
        r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Slack webhook", re.compile(r"hooks\.slack\.com/services/[A-Za-z0-9/]+")),
    ("Connection string with password", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|ftp)://"
        r"[^:@/\s]+:[^@/\s]+@", re.I)),
    ("ADO.NET connection string", re.compile(
        r"(?:Server|Data Source)=[^;]{2,};[^\"]*[Pp]assword=[^;\"\s]{4,}")),
]


FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")


def _toggle_fence(line, fence_char):
    """Return updated active fence char (or None)."""
    match = FENCE_RE.match(line)
    if not match:
        return fence_char
    char = match.group(1)[0]
    if fence_char is None:
        return char
    if char == fence_char:
        return None
    return fence_char


def _line_spans(text):
    """Yield (offset, raw_line_with_newline) for every line."""
    offset = 0
    for line in text.splitlines(keepends=True):
        yield offset, line
        offset += len(line)


def parse_sections(text):
    """[(title, normalized_title, body)] for every top-level '## ' heading.

    Headings inside fenced code blocks (for example an audited Markdown file
    quoted as Evidence) are ignored so target text cannot create/hide sections.
    """
    headers = []
    fence = None
    for offset, line in _line_spans(text):
        fence = _toggle_fence(line, fence)
        if fence is not None:
            continue
        match = re.match(r"^##\s+(.+?)\s*$", line.rstrip("\r\n"))
        if match:
            headers.append((offset, offset + len(line), match.group(1).strip()))
    out = []
    for i, (start, end, title) in enumerate(headers):
        body_start = end
        body_end = headers[i + 1][0] if i + 1 < len(headers) else len(text)
        out.append((title, title.lower(), text[body_start:body_end]))
    return out


def find_h3_headings(text):
    """[(start, end, heading_line)] ignoring '### ' lines inside code fences."""
    headers = []
    fence = None
    for offset, line in _line_spans(text):
        fence = _toggle_fence(line, fence)
        if fence is not None:
            continue
        if re.match(r"^###\s+", line):
            headers.append((offset, offset + len(line), line.rstrip("\r\n")))
    return headers


def find_section(sections, key):
    matches = [body for _, norm, body in sections if key in norm]
    return matches


def parse_tables(section_text):
    """[(headers, cells)] for every markdown table row (excluding header/rule)."""
    lines = section_text.splitlines()
    rows = []
    i = 0
    fence = None
    while i < len(lines):
        fence = _toggle_fence(lines[i], fence)
        if fence is not None:
            i += 1
            continue
        if (lines[i].strip().startswith("|")
                and i + 1 < len(lines)
                and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1])):
            headers = [c.strip() for c in lines[i].strip().strip("|").split("|")]
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                rows.append((headers, cells))
                i += 1
        else:
            i += 1
    return rows


def field_blocks(block):
    """{lowercase label: value text (may span continuation lines)}."""
    matches = list(FIELD_RE.finditer(block))
    fields = {}
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(block)
        label = match.group(1).strip().lower()
        value = match.group(2).strip()
        tail = block[match.end():end].strip()
        fields[label] = (value + ("\n" + tail if tail else "")).strip()
    return fields


def is_placeholder(value):
    v = value.strip()
    if not v:
        return True
    if re.fullmatch(r"<[^>]*>", v):
        return True
    return v.lower() in {"todo", "tbd", "n/a", "na", "-", "—"}


def is_unfilled(value):
    """Optional field is present but still a template/empty placeholder."""
    v = value.strip()
    return not v or bool(re.fullmatch(r"<[^>]*>", v))


def safe_display(value, limit=100):
    """Redact secret-shaped text and control chars before echoing report text.

    Validator errors must never repeat a leaked secret into terminal or CI logs,
    even when the secret sits in a heading, Where field, or table cell.
    """
    out = str(value)
    for _, pattern in SECRET_PATTERNS:
        out = pattern.sub("<redacted>", out)
    out = re.sub(r"[\x00-\x1f\x7f]+", " ", out)
    return out[:limit]


def split_citations(field_text):
    """[(path, lo|None, hi|None, is_anchor)] from a Where field."""
    tokens = []
    occupied = []
    for match in FILE_ANCHOR_RE.finditer(field_text):
        occupied.append((match.start(), match.end()))
        tokens.append((match.group(1), None, None, True))
    for match in LINE_CITE_RE.finditer(field_text):
        if any(lo <= match.start() < hi for lo, hi in occupied):
            continue
        lo = int(match.group(2))
        hi = int(match.group(3) or match.group(2))
        tokens.append((match.group(1), lo, hi, False))
    return tokens


def within(path, root):
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def check_citation(repo, token):
    path_text, lo, hi, is_anchor = token
    p = Path(path_text)
    if p.is_absolute() or ".." in p.parts:
        return f"citation escapes the repository: {path_text}"
    full = repo / p
    if not full.exists():
        if is_anchor:
            return None  # absence/file-level anchor (e.g. requirements.txt:-)
        return f"cited file does not exist: {safe_display(path_text, 200)}"
    try:
        resolved = full.resolve(strict=True)
    except OSError as exc:
        return f"cannot resolve cited file {path_text}: {exc}"
    if not within(resolved, repo):
        return f"cited file resolves outside the repository (symlink escape): {path_text}"
    if not resolved.is_file():
        return f"cited path is not a regular file: {path_text}"
    if lo is None:
        return None
    if lo < 1 or hi < lo:
        return f"invalid line range in citation: {path_text}:{lo}-{hi}"
    try:
        line_count = len(resolved.read_text(encoding="utf-8").splitlines())
    except (UnicodeDecodeError, OSError):
        return f"cited file is not readable UTF-8 text: {path_text}"
    if hi > line_count:
        return (f"citation line {hi} is past the end of {path_text} "
                f"({line_count} lines)")
    return None


def validate(text, repo=None, check_secrets=True):
    errors = []
    sections = parse_sections(text)

    found_sections = {}
    for label, key in REQUIRED_SECTIONS:
        matches = find_section(sections, key)
        if not matches:
            errors.append(f"missing required section: ## {label}")
        elif len(matches) > 1:
            errors.append(f"duplicate required section: ## {label}")
        else:
            found_sections[key] = matches[0]

    # --- Findings -----------------------------------------------------------
    findings_text = found_sections.get("findings", "")
    h3_blocks = find_h3_headings(findings_text)
    findings = {}
    for i, (h_start, h_end, header) in enumerate(h3_blocks):
        end = h3_blocks[i + 1][0] if i + 1 < len(h3_blocks) else len(findings_text)
        block = findings_text[h_end:end]
        hm = FINDING_HDR_RE.match(header)
        if not hm:
            errors.append(
                f"malformed finding heading (want '### SEC-NNN: title — SEVERITY'): "
                f"{safe_display(header.strip(), 100)}")
            continue
        fid, title, severity = hm.group(1).upper(), hm.group(2).strip(), hm.group(3).lower()
        if fid in findings:
            errors.append(f"duplicate finding id: {fid}")
            continue
        findings[fid] = severity
        if not title:
            errors.append(f"{fid}: empty title")
        fields = field_blocks(block)
        for field in REQUIRED_FIELDS:
            key = field.lower()
            if key not in fields:
                errors.append(f"{fid}: missing '- **{field}:**' field")
            elif field == "Evidence":
                value = fields[key]
                if "```" in value:
                    inner = re.sub(r"```[^\n]*", "", value).strip()
                    if not inner:
                        errors.append(f"{fid}: Evidence code block is empty")
                elif is_placeholder(value):
                    errors.append(f"{fid}: Evidence is empty or a placeholder")
            elif field == "References":
                # References is explicitly "if applicable"; n/a / none is valid.
                pass
            elif is_placeholder(fields[key]):
                errors.append(f"{fid}: {field} is empty or a placeholder")
        for field in OPTIONAL_FIELDS:
            key = field.lower()
            # Optional fields may legitimately say n/a; only reject empty or
            # unfilled <template> text.
            if key in fields and is_unfilled(fields[key]):
                errors.append(f"{fid}: {field} is present but empty or a placeholder")

        cwe = fields.get("cwe", "")
        if cwe and not re.search(r"\bCWE-\d+\b", cwe):
            errors.append(f"{fid}: CWE must contain a CWE-<number> id")
        falsifier = fields.get("falsifier", "")
        if falsifier and len(falsifier.strip()) < 4 and not is_placeholder(falsifier):
            errors.append(f"{fid}: Falsifier is too short to name a checked near-miss")
        evidence = fields.get("evidence", "")
        if evidence and evidence.strip() in {"```", "``` ", "```text\n```"}:
            errors.append(f"{fid}: Evidence code block is empty")

        where = fields.get("where", "")
        if where:
            tokens = split_citations(where)
            if not tokens:
                errors.append(
                    f"{fid}: Where has no path:line (or path:-) citation: "
                    f"{safe_display(where.strip(), 80)}")
            elif repo is not None:
                for token in tokens:
                    problem = check_citation(repo, token)
                    if problem:
                        errors.append(f"{fid}: {problem}")

    # --- Summary counts -----------------------------------------------------
    summary_text = found_sections.get("summary", "")
    summary_rows = parse_tables(summary_text)
    declared = None
    if not summary_rows:
        errors.append("Summary section has no severity count table")
    else:
        declared = {}
        for _, cells in summary_rows:
            if len(cells) < 2:
                continue
            label = cells[0].lower()
            for sev in SEVERITIES:
                if sev in label:
                    if not re.fullmatch(r"\d+", cells[1].strip()):
                        errors.append(
                            f"Summary count for {sev} is not an integer: "
                            f"{safe_display(cells[1], 40)}")
                    else:
                        declared[sev] = int(cells[1])
        if not declared:
            errors.append("Summary table has no critical/high/medium/low count rows")
    if declared is not None:
        actual = {sev: 0 for sev in SEVERITIES}
        for sev in findings.values():
            actual[sev] += 1
        for sev in SEVERITIES:
            if sev in declared and declared[sev] != actual[sev]:
                errors.append(
                    f"Summary {sev} count is {declared[sev]} but Findings has {actual[sev]}")
            if sev not in declared and actual[sev] > 0:
                errors.append(f"Summary table is missing a row for {sev} ({actual[sev]} found)")

    # --- Coverage matrix ----------------------------------------------------
    matrix_text = found_sections.get("coverage matrix", "")
    matrix_rows = parse_tables(matrix_text)
    if not matrix_rows:
        errors.append("Coverage matrix has no actor x surface table rows")
    not_assessed = found_sections.get("not assessed", "")
    not_assessed_lower = not_assessed.lower()
    not_assessed_cells = []
    for headers, cells in matrix_rows:
        if len(cells) != len(headers):
            errors.append(
                f"Coverage matrix row has {len(cells)} cells for {len(headers)} columns: "
                f"{safe_display(' | '.join(cells), 90)}")
            continue
        surface = cells[0].strip("`*_ ").lower()
        for col, cell in enumerate(cells[1:], 1):
            actor = headers[col].strip().lower() if col < len(headers) else f"col{col}"
            display_cell = safe_display(cell, 100)
            markers = [m for m in ("✅", "🟢", "⬜") if m in cell]
            if len(markers) > 1:
                errors.append(
                    f"Coverage cell has multiple dispositions: "
                    f"{safe_display(surface)} x {safe_display(actor)}: {display_cell}")
                continue
            if markers == ["✅"]:
                ids = re.findall(r"SEC-\d+", cell, re.I)
                if not ids:
                    errors.append(
                        f"✅ cell does not cite a SEC id: "
                        f"{safe_display(surface)} x {safe_display(actor)}")
                for fid in ids:
                    if fid.upper() not in findings:
                        errors.append(
                            f"✅ cell cites unknown finding {fid}: "
                            f"{safe_display(surface)} x {safe_display(actor)}")
            elif markers == ["🟢"]:
                detail = cell.replace("🟢", "").replace("🟢", "").strip()
                if len(detail) < 2:
                    errors.append(
                        f"🟢 cell must name the verified control: "
                        f"{safe_display(surface)} x {safe_display(actor)}")
            elif markers == ["⬜"]:
                not_assessed_cells.append((surface, actor))
            elif re.match(r"^\s*(?:n[/-]?a\b|—|–|-)", cell, re.I):
                pass
            else:
                errors.append(
                    f"Coverage cell not dispositioned (✅/🟢/⬜/n/a): "
                    f"{safe_display(surface)} x {safe_display(actor)}: {display_cell!r}")
    if not_assessed_cells:
        if not not_assessed.strip() or not_assessed.strip().lower() in {"none", "none."}:
            errors.append("Coverage matrix has ⬜ cells but 'Not assessed' is empty")
        for surface, actor in not_assessed_cells:
            label = surface or actor
            if label and label not in not_assessed_lower:
                errors.append(
                    f"⬜ cell not named in 'Not assessed': "
                    f"'{safe_display(label)}' (actor '{safe_display(actor)}')")

    # --- Census receipts ----------------------------------------------------
    census_text = found_sections.get("census receipts", "")
    census_rows = parse_tables(census_text)
    incomplete_rows = []
    if not census_rows:
        errors.append("Census receipts has no rows")
    for headers, cells in census_rows:
        lower_headers = [h.lower() for h in headers]
        hits_idx = next((i for i, h in enumerate(lower_headers) if "hit" in h), 2)
        disp_idx = next((i for i, h in enumerate(lower_headers) if "dispos" in h), 3)
        if len(cells) <= max(hits_idx, disp_idx):
            errors.append(
                f"Census row has too few columns: "
                f"{safe_display(' | '.join(cells), 120)}")
            continue
        try:
            hits = int(cells[hits_idx].replace(",", "").strip())
            disp = int(cells[disp_idx].replace(",", "").strip())
        except ValueError:
            errors.append(
                f"Census row counts are not integers: "
                f"{safe_display(' | '.join(cells), 120)}")
            continue
        if hits < 0 or disp < 0:
            errors.append(
                f"Census row has negative counts: "
                f"{safe_display(' | '.join(cells), 120)}")
        elif disp > hits:
            errors.append(
                f"Census row has dispositioned ({disp}) > hits ({hits})")
        elif disp < hits:
            incomplete_rows.append(cells[0])
    if incomplete_rows:
        preamble = text.split("## ", 1)[0]
        if "INCOMPLETE" not in preamble.upper():
            errors.append(
                "Census receipts show dispositioned < hits "
                f"({len(incomplete_rows)} row(s)); the report header must say INCOMPLETE")

    # --- Secret redaction ---------------------------------------------------
    if check_secrets:
        for kind, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                snippet = match.group(0)
                # Documentation/fix examples often use obvious placeholder
                # credentials (user:password@, <token>); do not false-positive
                # on those connection strings.
                if "connection string" in kind.lower():
                    low = snippet.lower()
                    if any(p in low for p in (
                            ":pass@", "password@", "secret@", "example",
                            "changeme", "redacted", "<", "${", "{{")):
                        continue
                line = text.count("\n", 0, match.start()) + 1
                # Never echo any part of the matched value into terminal/CI logs.
                errors.append(
                    f"report leaks a full {kind} value at line {line}; "
                    "redact it to a short non-secret prefix and cite path:line")

    return errors, findings


def build_selftest_report():
    return """# Security Audit — demo

Date: 2026-12-31 | Scope: test | Auditor: selftest
Knowledge base: test | Live checks: none

## Stack
Python demo.

## Summary
| Severity | Count |
|---|---|
| Critical | 1 |
| High | 1 |
| Medium | 0 |
| Low | 0 |

## Findings

### SEC-001: SQL injection — CRITICAL
- **Where:** `app.py:2-3`
- **CWE:** CWE-89 (SQL Injection)
- **Evidence:**
  ```python
  cur.execute("SELECT * FROM t WHERE id = %s" % req_id)
  ```
- **Falsifier:** checked the query uses `%` string formatting, not a bound parameter
- **Impact:** authenticated user reads other rows
- **Fix:** use a bound parameter
- **References:** CWE-89

### SEC-002: Weak reset token — HIGH
- **Where:** `app.py:5`
- **CWE:** CWE-330 (Use of Insufficiently Random Values)
- **Evidence:**
  ```python
  token = random.randint(100000, 999999)
  ```
- **Falsifier:** confirmed this token gates password reset, not a display-only code
- **Holds if:** the reset endpoint is reachable without an existing session
- **Impact:** attacker guesses reset tokens
- **Fix:** use `secrets.token_urlsafe(32)`
- **References:** CWE-330

## Coverage matrix (actor x surface)
| Surface | anonymous | user |
|---|---|---|
| Public catalog | 🟢 read-only allowlist | n/a |
| Admin export | ✅ SEC-001 | ⬜ not-assessed |

## Not assessed
- Admin export x user — would need a live admin session

## False positives dispositioned
- `escapeHtml` helper on the catalog path is safe

## Census receipts
| Census | hits | dispositioned |
|---|---|---|
| SQL string formatting | 3 | 3 |

## Recommended fix order
1. SEC-001
"""


def selftest():
    def expect(name, text, should_pass, repo=None):
        errors, _ = validate(text, repo=repo)
        ok = (not errors) if should_pass else bool(errors)
        if not ok:
            detail = "; ".join(errors[:3]) if errors else "no errors"
            return f"{name}: expected {'pass' if should_pass else 'fail'} but got {detail}"
        return None

    failures = []
    good = build_selftest_report()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "app.py").write_text(
            "line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")
        (root / "package.json").write_text("{}\n", encoding="utf-8")

        def check(name, text, should_pass):
            failure = expect(name, text, should_pass, repo=root)
            if failure:
                failures.append(failure)

        check("valid report", good, True)

        # Field and structure mutations
        check("missing Falsifier", good.replace(
            "- **Falsifier:** checked the query uses `%` string formatting, not a bound parameter\n", ""), False)
        check("placeholder Falsifier", good.replace(
            "checked the query uses `%` string formatting, not a bound parameter", "<TBD>"), False)
        check("missing Evidence body", good.replace(
            "  cur.execute(\"SELECT * FROM t WHERE id = %s\" % req_id)\n", ""), False)
        check("bad CWE", good.replace("CWE-89 (SQL Injection)", "SQLI"), False)
        check("malformed heading", good.replace(
            "### SEC-001: SQL injection — CRITICAL",
            "### SEC-001: SQL injection"), False)
        check("duplicate SEC id", good.replace(
            "### SEC-002: Weak reset token — HIGH",
            "### SEC-001: Weak reset token — HIGH"), False)
        check("summary count mismatch", good.replace("| Critical | 1 |", "| Critical | 3 |"), False)
        check("missing summary row", good.replace("| High | 1 |\n", ""), False)
        check("missing required section", good.replace(
            "## Recommended fix order\n1. SEC-001\n", ""), False)

        # Source grounding mutations
        check("phantom line past EOF", good.replace("`app.py:2-3`", "`app.py:99`"), False)
        check("reversed line range", good.replace("`app.py:2-3`", "`app.py:3-2`"), False)
        check("path escape", good.replace("`app.py:5`", "`../outside.py:1`"), False)
        check("absolute path", good.replace("`app.py:5`", "`/etc/passwd:1`"), False)
        check("missing file with line", good.replace("`app.py:5`", "`missing.py:1`"), False)
        check("absence anchor path:-", good.replace(
            "`app.py:5`", "`requirements.txt:-`"), True)
        check("existing file anchor path:-", good.replace(
            "`app.py:5`", "`package.json:-`"), True)
        check("Where without citation", good.replace(
            "- **Where:** `app.py:2-3`", "- **Where:** the login handler"), False)
        check("citation in multi-line Where", good.replace(
            "- **Where:** `app.py:2-3`",
            "- **Where:** `app.py:2-3` and `app.py:5`"), True)

        # Without --repo, structural validation still runs and citations are not resolved
        errors, _ = validate(good.replace("`app.py:2-3`", "`does-not-exist.py:99`"))
        if errors:
            failures.append(f"repo-less validation should skip grounding: {errors[:1]}")

        # Valid-report tolerance (avoid false failures on reasonable variants)
        check("References n/a", good.replace(
            "- **References:** CWE-89", "- **References:** n/a"), True)
        check("N/A with reason", good.replace(
            "| Public catalog | 🟢 read-only allowlist | n/a |",
            "| Public catalog | 🟢 read-only allowlist | N/A (public catalog data) |"), True)
        check("Not assessed names surface only", good.replace(
            "- Admin export x user — would need a live admin session",
            "- Admin export — would need a live admin session"), True)
        check("placeholder connection string", good.replace(
            "token = random.randint(100000, 999999)",
            "url = 'postgres://user:password@example.com/db'"), True)
        check("optional field n/a", good.replace(
            "- **Falsifier:** checked the query uses `%` string formatting, not a bound parameter",
            "- **Falsifier:** checked the query uses `%` string formatting, not a bound parameter\n"
            "- **Holds if:** n/a"), True)
        check("n-a coverage cell", good.replace(
            "| Public catalog | 🟢 read-only allowlist | n/a |",
            "| Public catalog | 🟢 read-only allowlist | n-a |"), True)
        check("markdown headings inside fenced evidence do not break parsing",
              good.replace(
                  "  cur.execute(\"SELECT * FROM t WHERE id = %s\" % req_id)",
                  "## Summary\n### SEC-999: fake — CRITICAL\n"
                  "cur.execute(\"SELECT * FROM t WHERE id = %s\" % req_id)"), True)

        # Coverage matrix mutations
        check("undispositioned cell", good.replace(
            "🟢 read-only allowlist", "maybe safe"), False)
        check("✅ unknown SEC", good.replace("✅ SEC-001", "✅ SEC-099"), False)
        check("✅ without SEC id", good.replace("✅ SEC-001", "✅ covered"), False)
        check("🟢 without control", good.replace(
            "🟢 read-only allowlist", "🟢"), False)
        check("⬜ not in Not assessed", good.replace(
            "- Admin export x user — would need a live admin session",
            "- catalog — would need a live admin session"), False)
        check("multiple dispositions", good.replace(
            "🟢 read-only allowlist", "🟢 read-only ✅ SEC-001"), False)
        check("empty coverage matrix", good.split("## Coverage matrix")[0]
              + "## Coverage matrix\nnone\n## " + good.split("## Coverage matrix")[1].split("## ", 1)[1], False)

        # Census mutations
        check("missing census receipts", good.replace(
            "| Census | hits | dispositioned |\n|---|---|---|\n| SQL string formatting | 3 | 3 |\n", ""), False)
        check("non-integer census", good.replace(
            "| SQL string formatting | 3 | 3 |", "| SQL string formatting | three | 3 |"), False)
        check("dispositioned > hits", good.replace(
            "| SQL string formatting | 3 | 3 |", "| SQL string formatting | 2 | 4 |"), False)
        check("incomplete without header", good.replace(
            "| SQL string formatting | 3 | 3 |", "| SQL string formatting | 3 | 2 |"), False)
        check("incomplete with INCOMPLETE header", good.replace(
            "# Security Audit — demo", "# Security Audit — demo (INCOMPLETE)").replace(
            "| SQL string formatting | 3 | 3 |", "| SQL string formatting | 3 | 2 |"), True)

        # Secret redaction
        leaked_text = good.replace(
            "token = random.randint(100000, 999999)",
            "token = 'AKIAIOSFODNN7EXAMPLE'")
        check("leaked AWS key", leaked_text, False)
        leak_errors, _ = validate(leaked_text, repo=root)
        if any("AKIA" in err for err in leak_errors):
            failures.append("secret-scan error message echoed part of the leaked value")
        where_leak = good.replace(
            "- **Where:** `app.py:2-3`", "- **Where:** AKIAIOSFODNN7EXAMPLE")
        where_errors, _ = validate(where_leak, repo=root)
        if not where_errors:
            failures.append("secret in Where should be rejected")
        if any("AKIA" in err for err in where_errors):
            failures.append("Where error message echoed part of the leaked value")
        heading_leak = good.replace(
            "### SEC-001: SQL injection — CRITICAL",
            "### SEC-001: AKIAIOSFODNN7EXAMPLE — CRITICAL")
        heading_errors, _ = validate(heading_leak, repo=root)
        if any("AKIA" in err for err in heading_errors):
            failures.append("heading error message echoed part of the leaked value")
        check("leaked private key", good.replace(
            "token = random.randint(100000, 999999)",
            "'-----BEGIN RSA PRIVATE KEY-----'"), False)
        check("leaked connection string", good.replace(
            "token = random.randint(100000, 999999)",
            "url = 'postgres://app:Fake4EvalsDoNotUse@db.internal/app'"), False)
        check("masked prefix is allowed", good.replace(
            "token = random.randint(100000, 999999)",
            "token = 'AKIA…'  # redacted"), True)

        # Symlink escaping the repo is rejected when symlinks are supported
        try:
            with tempfile.TemporaryDirectory() as outside_tmp:
                outside = Path(outside_tmp) / "outside-secret.py"
                outside.write_text("secret\n", encoding="utf-8")
                link = root / "link.py"
                if not link.exists():
                    link.symlink_to(outside)
                check("symlink escape", good.replace(
                    "`app.py:5`", "`link.py:1`"), False)
        except OSError:
            pass

    if failures:
        print(f"validate_report selftest: {len(failures)} failure(s)")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("validate_report selftest: all cases OK")
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Validate a SECURITY-AUDIT.md report contract and evidence citations.")
    parser.add_argument("report", nargs="?", help="path to SECURITY-AUDIT.md")
    parser.add_argument("--repo", help="audited repository root for citation grounding")
    parser.add_argument("--skip-secret-scan", action="store_true",
                        help="disable the report secret-leak check")
    parser.add_argument("--selftest", action="store_true",
                        help="run the validator's built-in mutation tests")
    args = parser.parse_args()

    if args.selftest:
        return selftest()
    if not args.report:
        parser.error("report path is required (or use --selftest)")

    report_path = Path(args.report)
    try:
        text = report_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read report {report_path}: {exc}", file=sys.stderr)
        return 2
    repo = None
    if args.repo:
        repo = Path(args.repo).resolve()
        if not repo.is_dir():
            print(f"error: --repo is not a directory: {args.repo}", file=sys.stderr)
            return 2
    errors, findings = validate(text, repo=repo, check_secrets=not args.skip_secret_scan)
    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        print(f"validate_report: FAIL ({len(errors)} error(s), {len(findings)} finding(s))")
        return 1
    print(f"validate_report: OK ({len(findings)} finding(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
