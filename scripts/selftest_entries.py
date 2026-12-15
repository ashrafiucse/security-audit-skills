#!/usr/bin/env python3
"""selftest_entries.py - vuln-db entry rot guard (CI).

The skills' detection greps are guarded by selftest_patterns.py against
planted fixtures; the ENTRIES' Detection greps (~3 per entry, 300+ files)
had no guard after their write-time dry-run. This closes that gap with
static guards against the failure modes actually observed:

  1. frontmatter schema (required keys, valid ecosystem/severity, published
     date matches the filename date)
  2. body sections (Summary / Detection / Fix / False positives)
  3. cross-references (sibling entry filenames exist; ../../../ skill refs
     resolve from the entries/ directory)
  4. corpus consistency (KEV TRIAGE LOG rows claiming 'entry' must have
     their CVE ids present in the entries corpus - catches stranded-branch
     content: work merged into a stacked branch that never reached main
     while the log rows did)
  4. Detection grep sanity, per rg/grep command in every bash block:
     - pattern regex compiles (python re; PCRE-only constructs are counted
       as skipped, not failed)
     - rg short-flag clusters containing 'r' FAIL (-r is --replace: the
       "-rn composes replace+line-number" trap; entries must never use it)
     - rg commands without an explicit path/glob FAIL (no path arg reads
       STDIN when piped - silent false negatives)
     - unknown rg LONG flags FAIL (typos hide as valid-looking flags)

Exit 1 on any failure. Run: python3 scripts/selftest_entries.py
Stdlib only (no yaml dependency).
"""
import re
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRIES = ROOT / "skills" / "cve-research" / "vuln-db" / "entries"

SECTIONS = ("## Summary", "## Detection", "## Fix", "## False positives")

# PCRE/ripgrep constructs python re cannot express -> skip (not fail)
PCRE_ONLY = re.compile(r"\\[pPhHzR]|\\x\{|\*\+|\?\+|\+\+|\\K|\(\?R|\(\?&|\\Q")

SEPARATORS = {"|", "||", ";", "&&", ">", ">>"}
# rg flags whose value is a pattern or a glob target
RG_PATTERN_FLAGS = {"-e", "--regexp"}
RG_GLOB_FLAGS = {"-g", "--glob"}
RG_VALUE_FLAGS = {"-e", "--regexp", "-g", "--glob", "-r", "--replace",
                  "-A", "--after-context", "-B", "--before-context",
                  "-C", "--context", "-t", "--type", "-T", "--type-not",
                  "--max-count", "--threads", "--separator", "--color",
                  "--engine", "--pre", "--pre-glob", "--type-add"}
KNOWN_LONG_FLAGS = {"--files", "--no-heading", "--line-number", "--column",
                    "--ignore-case", "--smart-case", "--case-sensitive",
                    "--fixed-strings", "--invert-match", "--word-regexp",
                    "--multiline", "--no-messages", "--quiet", "--text",
                    "--hidden", "--no-ignore", "--no-ignore-vcs", "--follow",
                    "--null", "--mmap", "--no-mmap", "--heading", "--pretty",
                    "--pcre2", "--sort", "--no-sort", "--version",
                    "--regexp", "--glob", "--replace", "--after-context",
                    "--before-context", "--context", "--type", "--type-not",
                    "--type-add", "--max-count", "--max-depth",
                    "--max-columns", "--threads", "--separator", "--color",
                    "--engine", "--pre", "--pre-glob", "--no-unicode",
                    "--unicode", "--json", "--stats", "--count",
                    "--count-matches", "--files-with-matches",
                    "--files-without-match", "--line-buffered",
                    "--passthru", "--encoding", "--binary", "--crlf"}


def shell_tokens(cmd, ctx, failures):
    """Quote-aware tokenization; truncate at separators/comments/redirects."""
    try:
        raw = shlex.split(cmd)
    except ValueError as e:
        failures.append(f"{ctx}: unquotable command ({e}): {cmd[:90]}")
        return None
    out = []
    for t in raw:
        if t in SEPARATORS or t.startswith("2>") or t == "1>" \
                or t.startswith("1>") or t == "#":
            break
        out.append(t)
    return out


def check_rg(tokens, cmd, ctx, failures, skip_path=False):
    """Validate one rg invocation's pattern, flags, and path presence."""
    patterns, paths = [], []
    i, only_positional = 1, False
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            only_positional = True
            i += 1
            continue
        if tok.startswith("-") and tok != "-" and not only_positional:
            if tok.startswith("--"):
                flag = tok.split("=")[0]
                if "=" in tok:
                    # --glob='*.py' / --max-count=3 style
                    val = tok.split("=", 1)[1]
                    if flag in RG_PATTERN_FLAGS:
                        patterns.append(val.strip("'\""))
                    elif flag in RG_GLOB_FLAGS:
                        paths.append(val)
                elif flag in RG_VALUE_FLAGS:
                    if i + 1 < len(tokens):
                        val = tokens[i + 1]
                        if flag in RG_PATTERN_FLAGS:
                            patterns.append(val)
                        elif flag in RG_GLOB_FLAGS:
                            paths.append(val)
                        i += 1
                elif flag not in KNOWN_LONG_FLAGS:
                    failures.append(f"{ctx}: unknown rg flag '{tok}'")
            else:
                # short flag cluster: -n, -ni, -A2 (glued context), -g*.py
                body = tok[1:]
                if "r" in body:
                    failures.append(
                        f"{ctx}: rg flag '{tok}' contains 'r' - -r is "
                        f"--replace (the -rn replace+line-number trap)")
                if body.startswith(("A", "B", "C")) and body[1:].isdigit():
                    pass  # glued context count
                elif body.startswith(("e", "g")) and len(body) > 1:
                    val = body[1:]
                    if body[0] == "e":
                        patterns.append(val)
                    else:
                        paths.append(val)
                # other short clusters (-ni, -l, -S...) need no value
            i += 1
            continue
        # positional
        if not patterns:
            patterns.append(tok)
        else:
            paths.append(tok)
        i += 1
    if "--files" in tokens:
        return
    for pat in patterns:
        if PCRE_ONLY.search(pat):
            return  # counted as skipped upstream
        try:
            re.compile(pat)
        except re.error as e:
            failures.append(f"{ctx}: regex does not compile ({e}): {pat[:90]}")
    if patterns and not paths and not skip_path:
        failures.append(
            f"{ctx}: rg has no explicit path/glob - reads STDIN when "
            f"piped (silent false negative): {cmd[:90]}")


def check_grep(tokens, ctx, failures):
    """grep(-E/-P): only the pattern regex is checked (-r is legit for grep)."""
    if not any(t.startswith("-E") or t.startswith("-P") for t in tokens):
        return
    pats = [t for t in tokens[1:] if not t.startswith("-")]
    pat = pats[0] if pats else None
    if pat and not PCRE_ONLY.search(pat):
        try:
            re.compile(pat)
        except re.error as e:
            failures.append(f"{ctx}: grep regex does not compile ({e}): {pat[:90]}")


def check_line(line, ctx, failures, tail_only=False):
    for sep in ("||", "|", ";", "&&"):
        if f" {sep} " in line:
            parts = line.split(f" {sep} ")
            head = parts[0].strip()
            tail = parts[1].strip() if len(parts) > 1 else ""
            if head.startswith(("rg", "grep")):
                # head of a pipeline: full checks - a leading rg with no
                # path reads EMPTY stdin in non-tty shells (agent tools)
                check_line(head, ctx, failures)
            if tail.startswith(("rg", "grep")):
                # tail of a pipeline: stdin comes from the pipe (legit) -
                # regex + flag-trap checks only, path rule does not apply
                check_line(tail, ctx, failures, tail_only=True)
            return
    if not (line.startswith("rg ") or line.startswith("grep ")):
        return
    tokens = shell_tokens(line, ctx, failures)
    if tokens is None:
        return
    if tokens[0] == "rg":
        check_rg(tokens, line, ctx, failures, skip_path=tail_only)
    else:
        check_grep(tokens, ctx, failures)


def fm_value(block, key):
    m = re.search(rf"^{key}:\s*(.+)$", block, re.M)
    if not m:
        return None
    v = m.group(1).strip()
    if v.startswith("[") or v.startswith("- "):
        return v  # list/complex - presence only
    return v.strip('"').strip("'")


def main():
    failures, n_greps, n_skipped = [], 0, 0
    files = sorted(ENTRIES.glob("*.md"))
    for f in files:
        rel = f.name
        text = f.read_text(encoding="utf-8")
        m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
        if not m:
            failures.append(f"{rel}: no frontmatter block")
            continue
        block = m.group(1)
        eco, sev = fm_value(block, "ecosystem"), fm_value(block, "severity")
        pub = fm_value(block, "published")
        for key in ("id", "title", "published", "ecosystem", "severity",
                    "affected", "fixed", "references"):
            if fm_value(block, key) is None:
                failures.append(f"{rel}: missing frontmatter key '{key}'")
        if eco and eco not in ("npm", "pypi", "rubygems", "crates-io",
                               "packagist", "go", "maven", "nuget", "infra",
                               "multi"):
            failures.append(f"{rel}: bad ecosystem {eco!r}")
        if sev and sev not in ("critical", "high", "medium", "low"):
            failures.append(f"{rel}: bad severity {sev!r}")
        if pub and re.match(r"^\d{4}-\d{2}-\d{2}$", pub):
            if not rel.startswith(pub + "-"):
                failures.append(f"{rel}: filename date != published {pub}")
        elif pub:
            failures.append(f"{rel}: bad published date {pub!r}")
        for sec in SECTIONS:
            if sec not in text:
                failures.append(f"{rel}: missing section '{sec}'")
        for ref in re.findall(r"\d{4}-\d{2}-\d{2}-[a-z0-9.\-]+\.md", text):
            if not (ENTRIES / ref).exists():
                failures.append(f"{rel}: dangling entry cross-ref {ref}")
        for ref in re.findall(r"\.\./\.\./\.\./[A-Za-z0-9._\-/]+", text):
            if not (ENTRIES / ref).resolve().exists():
                failures.append(f"{rel}: dangling skill cross-ref {ref}")
        for det in re.finditer(r"## Detection\n(.*?)(?=\n## |\Z)", text, re.S):
            for code in re.findall(r"```(?:bash|sh|shell)?\n(.*?)```",
                                   det.group(1), re.S):
                for line in code.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") \
                            or line.startswith("Affected") \
                            or not line[0:1].isalpha():
                        continue
                    if line.startswith(("rg ", "grep ")) or " | rg " in line \
                            or " | grep " in line:
                        n_greps += 1
                        before = len(failures)
                        check_line(line, rel, failures)
                        if PCRE_ONLY.search(line):
                            n_skipped += 1
    # corpus consistency: log entry-rows vs entries corpus (stranded-branch guard)
    log_text = (ROOT / "skills" / "cve-research" / "vuln-db" /
                "kev-triage-log.md").read_text(encoding="utf-8")
    corpus = "\n".join(f.read_text(encoding="utf-8") for f in files)
    claimed = set()
    for line in log_text.splitlines():
        if "| entry" in line:
            claimed.update(re.findall(r"CVE-\d{4}-\d{4,7}", line))
    for cid in sorted(claimed):
        if cid not in corpus:
            failures.append(
                f"log claims entry {cid} but no entry file carries it "
                f"(stranded branch?)")
    if failures:
        print(f"ENTRY SELFTEST FAILURES ({len(failures)}):")
        for f_ in failures:
            print(f"  - {f_}")
        return 1
    print(f"selftest_entries: {len(files)} entries OK "
          f"({n_greps} detection greps checked, {n_skipped} PCRE-skipped)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
