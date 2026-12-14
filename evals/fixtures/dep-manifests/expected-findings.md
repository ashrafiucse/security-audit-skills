# dep-manifests — Expected results

Parser coverage fixture: 4 lockfile formats, 8 unique package@version pairs total
(gradle 3, swift 1, conan 2, mix 2). The `empty=annotationProcessor` gradle line and
the `:path` mix dep must be ignored.

| Must be detected | Source | Notes |
|---|---|---|
| `Maven:org.apache.logging.log4j:log4j-core@2.14.1` | gradle.lockfile | Log4Shell range → OSV must return advisories (network) |
| `Maven:org.springframework:spring-webmvc@5.3.16` | gradle.lockfile | parse only |
| `SwiftURL:https://github.com/Alamofire/Alamofire.git@5.6.4` | Package.resolved (v2) | parse only |
| `ConanCenter:openssl@1.1.1k` | conan.lock | revision hash must be stripped |
| `ConanCenter:zlib@1.2.11` | conan.lock | parse only |
| `Hex:phoenix@1.6.6`, `Hex:plug_crypto@1.2.2` | mix.lock | parse only; `:path` dep skipped |
| `[HYGIENE] elixir-nolock/mix.exs` (lockfile-absent finding) | elixir-nolock/mix.exs | must list `phoenix "~> 1.6"`, `ecto_sql "~> 3.7"`, `poison ">= 0.0.0"`, `plug_crypto "~> 1.2"` — names + specs only, NEVER OSV queries (mix.exs specs are ranges, not exact versions) |

## Near-misses (must NOT trigger)

- **mix.exs at the fixture root sits next to mix.lock** → NO `[HYGIENE]` finding: exact
  versions come from mix.lock (behavior unchanged: `Hex:phoenix@1.6.6`,
  `Hex:plug_crypto@1.2.2`). This is a parser-output assertion, not expressible as a
  selftest file rule — enforced by the CI osv run (pair count stays 8; only
  `elixir-nolock/` gets a hygiene line) and pinned by the root mix.exs selftest rule.
- The root mix.exs `{:local_util, path: ...}` dep has no quoted version spec — not
  parsed (fail-soft on odd shapes, mirrors the mix.lock `:path` skip).
- mix.exs dep SPECS must never surface as package@version pairs (count stays 8).

Script self-check (also enforced in CI):
- output contains "8 unique package@version pairs"
- output contains "log4j-core@2.14.1" with at least one [VULN] advisory
- output contains the `[HYGIENE] elixir-nolock/mix.exs` line listing the four dep specs above
