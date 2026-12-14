#!/usr/bin/env python3
"""mutation_test.py — mutation testing for the detection-pattern RULES.

Automates the adversarial-drill discipline: mutate the FIXTURE PLANTS guarded
by scripts/selftest_patterns.py and fail when a documented pattern regresses
(stops matching mutants it is supposed to catch).

For every rule in selftest_patterns.RULES the planted line (the fixture line
containing expected_substring that the rule's regex matches) is mutated in
bounded ways:

  SPACING  insert whitespace around operators / after commas & parens
           (single-kind mutants: paren-open, paren-close, comma, eq-open,
           eq-close, colon-open, colon-close, plus-open, plus-close; plus a
           composed parens+commas mutant and a whitespace-run collapse)
  CASE     flip whole alphabetic tokens (1-2 per mutant) that overlap the
           regex match span — whole-token flips, never char-wise
  SUFFIX   append '  // note' and/or ' ;' to the line end
  QUOTE    swap surrounding quote style on quoted substrings ('x' <-> "x")

Each mutant line is tested against the rule's compiled regex:
CAUGHT (still matches) / ESCAPED (no longer matches).

Hard invariants (CI-failing):
  (a) regex carries (?i)      -> ALL case mutants must be CAUGHT
  (b) every rule              -> comment-suffix mutants must be CAUGHT
                                 (patterns are prefix-search, not anchored)
  (c) regex claims whitespace tolerance adjacent to the mutated operator
      (\\s* / \\s+ next to that char in the pattern source) -> that single-kind
      spacing mutant must be CAUGHT

Every other escape is MEASUREMENT, gated by scripts/mutation_baseline.json
(rule name -> escaped-count). CI fails when a rule's measurement escapes
INCREASE vs baseline. Rules absent from the baseline (new rules, e.g. new
language packs) are reported as NEW and skipped — never failed; the
orchestrator refreshes the baseline deliberately:

    python3 scripts/mutation_test.py --refresh-baseline

Exit 1 on invariant violations, baseline regressions, or fixture errors.
Stdlib only. selftest_patterns.py is IMPORTED (single source of truth) —
never re-parsed. MUST_NOT_MATCH / CONTENT_RULES lists are out of scope:
no-match rules assert absence (nothing to mutate) and multi-line content
rules do not fit the line-mutation model.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import selftest_patterns  # noqa: E402  (RULES / FIXTURES — do not re-parse)

BASELINE_PATH = SCRIPTS_DIR / "mutation_baseline.json"
BASELINE_NOTE = (
    "measurement-mutant escape counts per rule (invariant-covered mutants "
    "excluded); CI fails when a count INCREASES; refresh deliberately via "
    "python3 scripts/mutation_test.py --refresh-baseline"
)

COMMENT_SUFFIX = "  // note"
# End-anchored patterns (^[...]$ / \Z) are WHOLE-LINE contracts: a line with a
# trailing comment is genuinely out-of-contract for them (e.g. the decode-blobs
# blob plants mirror decode_blob.py's fullmatch semantics) — invariant (b)
# (prefix-search) does not apply to them by design.
END_ANCHORED = re.compile(r"(?:\$|\\Z)\s*$")
SEMI_SUFFIX = " ;"
ALPHA_RUN = re.compile(r"[A-Za-z]+")
FAMILIES = ("spacing", "case", "suffix", "quote")

# Single-kind spacing mutants: (class, char, side, prev-guard, next-guard).
# Guards keep compound operators intact (==, =>, ++, +=, ::, ://, ...).
SPACING_KINDS = [
    ("spacing:paren-open", "(", "after", "", ""),
    ("spacing:paren-close", ")", "before", "", ""),
    ("spacing:comma", ",", "after", "", ""),
    ("spacing:eq-open", "=", "before", "=!<>+-*/%&|^:", "=>"),
    ("spacing:eq-close", "=", "after", "=!<>+-*/%&|^:", "=>"),
    ("spacing:colon-open", ":", "before", ":", ":/\\"),
    ("spacing:colon-close", ":", "after", ":", ":/\\"),
    ("spacing:plus-open", "+", "before", "+=", "+="),
    ("spacing:plus-close", "+", "after", "+=", "+="),
]
SPACING_KIND_BY_CLASS = {cls: (ch, side) for cls, ch, side, _, _ in SPACING_KINDS}


@dataclass
class Mutant:
    cls: str        # fine-grained class, e.g. "spacing:eq-open"
    family: str     # spacing | case | suffix | quote
    text: str       # mutated line
    detail: str     # human hint for the report
    invariant: str  # "a" | "b" | "c" when hard-invariant covered, else ""


@dataclass
class RuleResult:
    name: str
    fixture: str
    pattern: str
    caught: int = 0
    escaped: int = 0
    families: dict = field(default_factory=dict)  # family -> [caught, escaped]
    escapes: list = field(default_factory=list)   # measurement escapes (cls, text)
    violations: list = field(default_factory=list)  # invariant escapes (cls, text)


@dataclass
class Violation:
    rule: str
    kind: str   # a | b | c
    cls: str
    pattern: str
    text: str
    detail: str


# ---------------------------------------------------------------- mutants

def quote_spans(text):
    """Spans of '…'/"…" substrings (naive scanner; handles \\ escapes).

    Returns (start, end, terminated) — unterminated spans mark the rest of
    the line as quoted but are not swappable.
    """
    spans = []
    open_char = None
    start = 0
    for i, ch in enumerate(text):
        if open_char is None:
            if ch in ("'", '"'):
                open_char, start = ch, i
        elif ch == open_char and text[i - 1] != "\\":
            spans.append((start, i + 1, True))
            open_char = None
    if open_char is not None:
        spans.append((start, len(text), False))
    return spans


def outside_quotes(text):
    mask = [True] * len(text)
    for s, e, _term in quote_spans(text):
        for i in range(s, e):
            mask[i] = False
    return mask


def _standalone(text, mask, ch, prev_bad, next_bad):
    """Indices of `ch` outside quotes, not part of a compound operator."""
    out = []
    for i, c in enumerate(text):
        if c != ch or not mask[i]:
            continue
        prev = text[i - 1] if i > 0 else ""
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if prev and prev in prev_bad:
            continue
        if nxt and nxt in next_bad:
            continue
        out.append(i)
    return out


def _pad(text, ch, side, prev_bad="", next_bad=""):
    """Insert one space after (or before) every standalone `ch` outside quotes."""
    mask = outside_quotes(text)
    pos = _standalone(text, mask, ch, prev_bad, next_bad)
    for i in sorted(pos, reverse=True):
        at = i + 1 if side == "after" else i
        text = text[:at] + " " + text[at:]
    return text


def _collapse(text):
    """Collapse runs of 2+ whitespace outside quotes to one space.

    Leading indentation and quoted content are left untouched.
    Returns None when nothing changed.
    """
    mask = outside_quotes(text)
    out = []
    i = 0
    changed = False
    while i < len(text):
        if text[i].isspace() and mask[i]:
            j = i
            while j < len(text) and text[j].isspace() and mask[j]:
                j += 1
            if j - i >= 2 and i > 0:
                out.append(" ")
                changed = True
            else:
                out.append(text[i:j])
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out) if changed else None


def spacing_mutants(line):
    out = []
    for cls, ch, side, prev_bad, next_bad in SPACING_KINDS:
        text = _pad(line, ch, side, prev_bad, next_bad)
        if text != line:
            out.append((cls, text, f"pad {side} {ch!r}"))
    # composed drill example: 'f(a, b)' -> 'f( a , b )' (measurement only)
    text = line
    for ch, side in (("(", "after"), (")", "before"), (",", "after")):
        text = _pad(text, ch, side)
    if text != line:
        out.append(("spacing:multi", text, "pad parens + commas"))
    collapsed = _collapse(line)
    if collapsed is not None:
        out.append(("spacing:collapse", collapsed, "collapse whitespace runs"))
    return out


def case_mutants(line, span):
    """Whole-token case flips for alphabetic tokens overlapping the match span."""
    s0, s1 = span
    tokens = [(m.start(), m.end()) for m in ALPHA_RUN.finditer(line)
              if m.start() < s1 and m.end() > s0]
    out = []
    for s, e in tokens[:3]:
        tok = line[s:e]
        low, up = tok.lower(), tok.upper()
        if low != tok:
            out.append(("case:lower", line[:s] + low + line[e:],
                        f"token {tok!r} -> lower"))
        if up != tok:
            out.append(("case:upper", line[:s] + up + line[e:],
                        f"token {tok!r} -> upper"))
    if len(tokens) >= 2:
        (s1_, e1_), (s2_, e2_) = tokens[0], tokens[1]
        t1, t2 = line[s1_:e1_], line[s2_:e2_]
        n1 = t1.lower() if t1.lower() != t1 else t1
        n2 = t2.upper() if t2.upper() != t2 else t2
        if n1 != t1 or n2 != t2:
            text = line[:s1_] + n1 + line[e1_:s2_] + n2 + line[e2_:]
            out.append(("case:double", text,
                        f"tokens {t1!r}->lower, {t2!r}->upper"))
    return out


def suffix_mutants(line):
    return [
        ("suffix:comment", line + COMMENT_SUFFIX, "append '  // note'"),
        ("suffix:semi", line + SEMI_SUFFIX, "append ' ;'"),
        ("suffix:comment+semi", line + SEMI_SUFFIX + COMMENT_SUFFIX,
         "append ' ;  // note'"),
    ]


def quote_mutants(line):
    """Swap 'x' <-> "x" on quoted substrings (skip unswappable content)."""
    swappable = []
    for s, e, terminated in quote_spans(line):
        if not terminated or e - s < 3:
            continue
        other = '"' if line[s] == "'" else "'"
        if other in line[s + 1:e - 1]:
            continue
        swappable.append((s, e, other))
    out = []
    for idx, (s, e, other) in enumerate(swappable[:3], 1):
        text = line[:s] + other + line[s + 1:e - 1] + other + line[e:]
        out.append((f"quote:swap-{idx}", text, f"swap quoted span {s}:{e}"))
    if len(swappable) > 3:
        text = line
        for s, e, other in sorted(swappable, reverse=True):
            text = text[:s] + other + text[s + 1:e - 1] + other + text[e:]
        out.append(("quote:swap-all", text, "swap every quoted span"))
    return out


_META = set("()[]{}|*+?.^$\\")


def _tolerates_whitespace(src, ch, side):
    """Does the regex source tolerate whitespace adjacent to a literal `ch`?

    Detects ``\\s*``/``\\s+`` directly before/after the literal char — meta
    chars must be escaped in the pattern source (``\\(\\s*``, ``\\s*\\)``) so
    quantifiers like ``\\w+`` are not misread — or adjacent to a character
    class containing it (``\\s*[:=]``, ``[:=]\\s*``).
    """
    esc = re.escape(ch)
    lit = (r"\\" + esc) if ch in _META else esc
    if side == "before":
        pats = (r"\\s[*+]\s*" + lit,
                r"\\s[*+]\s*\[[^\]\\]*" + esc)
    else:
        pats = (lit + r"\\s[*+]",
                r"\[[^\]\\]*" + esc + r"\]\\s[*+]")
    return any(re.search(p, src) for p in pats)


def generate_mutants(rx, pattern, line):
    m = rx.search(line)
    mutants = []
    for cls, text, detail in spacing_mutants(line):
        inv = ""
        if cls in SPACING_KIND_BY_CLASS:
            ch, side = SPACING_KIND_BY_CLASS[cls]
            if _tolerates_whitespace(pattern, ch, side):
                inv = "c"
        mutants.append(Mutant(cls, "spacing", text, detail, inv))
    if m is not None:
        for cls, text, detail in case_mutants(line, (m.start(), m.end())):
            inv = "a" if "(?i)" in pattern else ""
            mutants.append(Mutant(cls, "case", text, detail, inv))
    for cls, text, detail in suffix_mutants(line):
        inv = "b" if ("comment" in cls and not END_ANCHORED.search(pattern)) else ""
        mutants.append(Mutant(cls, "suffix", text, detail, inv))
    for cls, text, detail in quote_mutants(line):
        mutants.append(Mutant(cls, "quote", text, detail, ""))
    return mutants


# ---------------------------------------------------------------- runner

def load_baseline():
    if not BASELINE_PATH.exists():
        return None
    data = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    return {k: v for k, v in data.items()
            if not k.startswith("_") and isinstance(v, int)}


def run(refresh=False):
    errors = []
    violations = []
    results = []

    for name, pattern, fixture, expected_sub in selftest_patterns.RULES:
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            errors.append(f"{name}: regex does not compile: {exc}")
            continue
        path = selftest_patterns.FIXTURES / fixture
        if not path.exists():
            errors.append(f"{name}: fixture missing: {fixture}")
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        candidates = [ln for ln in lines if expected_sub in ln]
        planted = next((ln for ln in candidates if rx.search(ln)), None)
        if planted is None:
            if candidates:
                errors.append(
                    f"{name}: expected substring present but UNMATCHED in "
                    f"{fixture} (selftest should be red)")
            else:
                errors.append(
                    f"{name}: expected substring not found in {fixture}")
            continue

        res = RuleResult(name, fixture, pattern)
        for mu in generate_mutants(rx, pattern, planted):
            caught = rx.search(mu.text) is not None
            fam = res.families.setdefault(mu.family, [0, 0])
            if caught:
                res.caught += 1
                fam[0] += 1
            else:
                res.escaped += 1
                fam[1] += 1
                if mu.invariant:
                    violations.append(Violation(
                        name, mu.invariant, mu.cls, pattern, mu.text, mu.detail))
                    res.violations.append((mu.cls, mu.text))
                else:
                    res.escapes.append((mu.cls, mu.text))
        results.append(res)

    # ---- baseline drift gate -------------------------------------------
    baseline = load_baseline()
    baseline_missing = baseline is None
    if baseline_missing:
        baseline = {}
    new_rules = [r.name for r in results if r.name not in baseline]
    regressions = [(r, baseline[r.name]) for r in results
                   if r.name in baseline and len(r.escapes) > baseline[r.name]]
    improvements = [(r.name, len(r.escapes), baseline[r.name]) for r in results
                    if r.name in baseline and len(r.escapes) < baseline[r.name]]

    # ---- report ----------------------------------------------------------
    total_mutants = sum(r.caught + r.escaped for r in results)
    total_caught = sum(r.caught for r in results)
    total_escaped = sum(r.escaped for r in results)
    rate = (100.0 * total_escaped / total_mutants) if total_mutants else 0.0
    inv_counts = {k: sum(1 for v in violations if v.kind == k)
                  for k in ("a", "b", "c")}

    print(f"mutation_test: {len(results)} rules, {total_mutants} mutants "
          f"(caught={total_caught} escaped={total_escaped}, "
          f"escape-rate {rate:.1f}%)")
    print(f"invariant violations: {len(violations)} "
          f"(a-case={inv_counts['a']} b-suffix={inv_counts['b']} "
          f"c-spacing={inv_counts['c']}); errors: {len(errors)}")

    if violations:
        print(f"\nINVARIANT VIOLATIONS (hard, CI-failing): {len(violations)}")
        for v in violations:
            kind = {"a": "(a) case-insensitive rule missed a case mutant",
                    "b": "(b) comment-suffix mutant escaped (prefix-search)",
                    "c": "(c) whitespace-tolerant regex missed a spacing mutant"
                    }[v.kind]
            print(f"  [{v.kind}] {v.rule} — {v.cls} — {kind}")
            print(f"      regex : {v.pattern}")
            print(f"      mutant: {v.text[:120]}")
            print(f"      hint  : {v.detail}")

    if regressions:
        print(f"\nBASELINE REGRESSIONS (measurement escapes increased): "
              f"{len(regressions)}")
        for res, base in regressions:
            print(f"  {res.name}: {len(res.escapes)} escapes > baseline {base}")
            for cls, text in res.escapes:
                print(f"      {cls}: {text[:110]}")

    if new_rules:
        print(f"\nNEW RULES (absent from baseline — reported, never failed): "
              f"{len(new_rules)}")
        for i in range(0, len(new_rules), 6):
            print("  " + ", ".join(new_rules[i:i + 6]))
    if baseline_missing:
        print("\nWARNING: baseline file missing "
              f"({BASELINE_PATH.name}) — every rule counted as NEW; "
              "run: python3 scripts/mutation_test.py --refresh-baseline")
    if improvements:
        print(f"\nIMPROVEMENTS (escapes decreased — refresh baseline to adopt): "
              f"{len(improvements)}")
        for name, now, base in improvements:
            print(f"  {name}: {now} < {base}")

    if errors:
        print(f"\nERRORS: {len(errors)}")
        for e in errors:
            print(f"  - {e}")

    print(f"\n--- per-rule table (caught/escaped per mutant family) ---")
    for res in results:
        fams = "  ".join(
            f"{fam} {c}/{e}" for fam, (c, e) in
            sorted(res.families.items()) if c or e)
        esc = ""
        if res.escapes or res.violations:
            classes = [cls for cls, _ in res.escapes + res.violations]
            esc = "  esc: " + ", ".join(classes)
        print(f"  {res.name}  [{res.fixture}]  {fams}{esc}")

    # ---- baseline write / exit ------------------------------------------
    if refresh:
        data = {"_generated": datetime.now(timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"),
                "_note": BASELINE_NOTE}
        for res in results:
            data[res.name] = len(res.escapes)
        BASELINE_PATH.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        print(f"\nbaseline written: {BASELINE_PATH} ({len(results)} rules)")

    failed = bool(errors or violations or (not refresh and regressions))
    print(f"\nmutation_test: {'FAIL' if failed else 'PASS'}"
          f"{' (baseline refreshed)' if refresh else ''}")
    return 1 if failed else 0


def main():
    refresh = "--refresh-baseline" in sys.argv[1:]
    unknown = [a for a in sys.argv[1:]
               if a != "--refresh-baseline" and not a.startswith("-")]
    if unknown or any(a.startswith("-") and a != "--refresh-baseline"
                      for a in sys.argv[1:]):
        print(f"usage: {sys.argv[0]} [--refresh-baseline]",
              file=sys.stderr)
        return 2
    return run(refresh=refresh)


if __name__ == "__main__":
    sys.exit(main())
