# Eval Scoreboard

Round history for scored audits — the drift detector. Recall falling over
time = a pattern change broke old coverage; precision falling = noise
creeping in. Append rows automatically:

```bash
python3 scripts/score_audit.py <report.md> evals/fixtures/<fixture> \
    --append --label "what changed / PR #"
```

Manual additions (real-world benchmark rounds per `run.md`): copy the row
format. Phantoms are scorer-visible; near-miss violations (reporting a
"Must NOT trigger" item) are counted manually and go in the Trigger/Notes
column.

## Round history

| Date | Fixture/App | Recall | Precision | Phantoms | Found/Expected | Trigger |
|---|---|---|---|---|---|---|
| 2026-09-22 | node-vuln-app-2 | 90.91% | 100.00% | 0 | 10/11 | e2e baseline: subagent audit round (post v1.2.0) |
| 2026-09-22 | llm-vuln-app | 100.00% | 100.00% | 0 | 8/8 | e2e baseline: subagent audit round (post v1.2.0) |
| 2026-09-22 | iac-vuln-app | 100.00% | 100.00% | 0 | 17/17 | e2e baseline: subagent audit round (post v1.2.0) |
| 2026-09-22 | laravel-vuln-app | 100.00% | 100.00% | 0 | 11/11 | e2e frameworks round (post ground-truth fixes) |
| 2026-09-22 | django-vuln-app | 100.00% | 100.00% | 0 | 11/11 | e2e frameworks round (post ground-truth fixes) |
| 2026-09-22 | spring-vuln-app | 100.00% | 100.00% | 0 | 10/10 | e2e frameworks round (post ground-truth fixes) |
| 2026-09-22 | graphql-vuln-app | 100.00% | 100.00% | 0 | 11/11 | e2e frameworks round (post ground-truth fixes) |
| 2026-09-22 | mobile-vuln-app | 100.00% | 100.00% | 0 | 11/11 | e2e frameworks round (post ground-truth fixes) |
| 2026-09-22 | rails-vuln-app | 100.00% | 100.00% | 0 | 11/11 | e2e frameworks round — BLIND-EVAL COMPROMISED (rg scan printed 3 ground-truth lines into tool output; findings re-verified independently) |
| 2026-09-22 | flow-vuln-app | 100.00% | 100.00% | 0 | 10/10 | e2e flow-security round (new skill first run; blind hygiene honored) |
| 2026-09-22 | dep-risk-vuln-app | 100.00% | 100.00% | 0 | 8/8 | e2e dep-risk round (beyond-CVEs pack first run; blind hygiene honored) |
| 2026-09-22 | node-vuln-app | 100.00% | 100.00% | 0 | 13/13 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-22 | python-vuln-app | 100.00% | 100.00% | 0 | 13/13 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-22 | python-vuln-app-2 | 100.00% | 100.00% | 0 | 6/6 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-22 | infra-vuln | 100.00% | 100.00% | 0 | 9/9 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-22 | java-libs-vuln | 100.00% | 100.00% | 0 | 4/4 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-22 | web-hardening-vuln | 100.00% | 100.00% | 0 | 9/9 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-22 | rails-libs-vuln | 100.00% | 100.00% | 0 | 1/1 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-22 | spa-vuln-app | 100.00% | 100.00% | 0 | 2/2 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-22 | supply-chain-vuln | 100.00% | 100.00% | 0 | 3/3 | e2e gap-hunt wave (9/12; node3/crypto/dep-manifests blocked: subagent model availability) |
| 2026-09-23 | laravel-vuln-app | 100.00% | 100.00% | 0 | 12/12 | gate-v2 validation round — IN-PROCESS (ground-truth-aware; artifact/achievability validation, not blind recall). Blind re-run pending: subagent registry exhausted + no external CLI agents on PATH |
| 2026-09-23 | course-vuln-app | 100.00% | 100.00% | 0 | 6/6 | gate-v2 validation round — IN-PROCESS (same caveat) |
| 2026-09-23 | design-threat-review-vuln-app | 100.00% | 100.00% | 0 | 6/6 | gate-v2 validation round — IN-PROCESS (same caveat); round caught + fixed T-NNN scorer contract |
| 2026-09-23 | dotnet-vuln-app | 100.00% | 100.00% | 0 | 16/16 | knowledge-gap-closure round — IN-PROCESS (new dotnet-security skill + CVE-2019-18935 entry; artifact validation, not blind recall) |
| 2026-09-23 | surface-vuln-app | 100.00% | 100.00% | 0 | 15/15 | knowledge-gap-closure round — IN-PROCESS (auth-review LDAP pack: 11 prior rows re-verified + 4 new) |
| 2026-09-23 | spa-vuln-app | 100.00% | 100.00% | 0 | 3/3 | knowledge-gap-closure round — IN-PROCESS (config-hardening WebAssembly pack: 2 prior rows + 1 new) |
| 2026-09-23 | surface-vuln-app | 100.00% | 100.00% | 0 | 16/16 | issue-triage round — IN-PROCESS (KEV/NVD triage #22/#23; RBAC-wildcard plant added: 15 prior rows + 1 new) |
| 2026-09-24 | laravel-vuln-app | 100.00% | 100.00% | 0 | 22/22 | incident-conversion round — IN-PROCESS (trial-tenant email-blast report → Step 8 + F9; 13 prior rows re-verified + 8 new) |
| 2026-09-24 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 9/9 | generic-layer conversion round — IN-PROCESS (auth-review flag-gating + F9 on Node fixture; 5 prior rows re-verified + 4 new) |
| 2026-09-25 | flutter-security-vuln-app | 100.00% | 100.00% | 0 | 17/17 | new-skill blind round (flutter-security, fresh-context delegate agent) |
| 2026-09-25 | android-code-security-vuln-app | 100.00% | 100.00% | 0 | 22/22 | new-skill blind round (android-code-security, fresh-context delegate agent) |
| 2026-09-25 | gaps4-vuln-app | 100.00% | 100.00% | 0 | 4/4 | adversarial-drill round (gaps4: unknown sinks + split construction vs injection-flaws) |
| 2026-09-26 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 11/11 | session-resume round — IN-PROCESS (interrupted conversion completed: webhook-receiver-auth + profile-ATO plants now selftest-guarded; 9 prior rows re-verified + 2 new) |
| 2026-09-26 | llm-vuln-app | 100.00% | 100.00% | 0 | 11/11 | session-resume round — IN-PROCESS (interrupted MCP conversion completed: §7 MCP-server census + mcp_server.py plants now selftest-guarded; 7 prior rows re-verified + 4 new) |
| 2026-09-27 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 13/13 | triage round — IN-PROCESS (issues #36–#38: CVE-2026-97063/97064 one-time-code class → auth-review §3 census + 2 new plants + safe counterparts; 11 prior rows re-verified + 2 new) |
| 2026-09-29 | infra-vuln | 100.00% | 100.00% | 0 | 11/11 | triage round — IN-PROCESS (issues #40-#42: obot CVE-2026-101065 quickstart class → container-iac compose auth-off+published-port rule; 10 prior rows re-verified + 1 new + hardened-compose.yml near-miss) |
| 2026-09-29 | llm-vuln-app | 100.00% | 100.00% | 0 | 12/12 | triage round — IN-PROCESS (issues #41-#42: obot CVE-2026-101084 mcp-connect authz class → llm-security §7 connect rule; 11 prior rows re-anchored after insert + 1 new) |
| 2026-09-30 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 14/14 | triage round — IN-PROCESS (issues #46-#47: Dockhand CVE-2026-53988 fail-open webhook guard → auth-review rule; 13 prior rows re-verified + 1 new + fail-closed safe counterpart) |
| 2026-09-30 | llm-vuln-app | 100.00% | 100.00% | 0 | 13/13 | triage round — IN-PROCESS (issues #46-#47: LightLLM CVE-2026-103040/103041 RPyC+pickle → llm-security §3 rule; 12 prior rows re-verified + 1 new + localhost/authenticated safe counterpart) |
| 2026-10-01 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 15/15 | triage round — IN-PROCESS (issue #49: Cisco CVE-2026-76504 CWE-177 raw-URI authz → auth-review §1 rule; 14 prior rows re-verified + 1 new + mount-time safe counterpart) |
| 2026-10-01 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 17/17 | triage round — IN-PROCESS (issue #50: ground-station setup-mode + Fleet identifier-as-credential → auth-review rules; 15 prior rows re-verified + 2 new + setup-gated/enrolled-secret safe counterparts) |
| 2026-10-01 | wp-vuln-app | 100.00% | 100.00% | 0 | 1/1 | triage round — IN-PROCESS (issue #50: LatePoint do_shortcode-on-input class → injection-flaws §SSTI grep extension; new micro-fixture + constant-string safe counterpart) |
| 2026-10-03 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 19/19 | triage round — IN-PROCESS (issues #52-#53: DevKit CVE-2026-14378 request-derived-principal authz + Divi CVE-2026-19660 session-establishing callback → auth-review rules; 17 prior rows re-verified + 2 new + session-principal/payload-identity safe counterparts) |
| 2026-10-03 | llm-vuln-app | 100.00% | 100.00% | 0 | 14/14 | triage round — IN-PROCESS (issues #52-#53: Mooncake CVE-2026-103765 unauth control-plane metadata service → llm-security §3 rule; 13 prior rows re-verified + 1 new + authenticated/loopback safe counterpart + mooncake version pin) |
| 2026-10-03 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 21/21 | triage round — IN-PROCESS (issues #55-#56: UTMStack CVE-2026-82041 WS command-forwarding + CVE-2026-82042 internal-key master auth → auth-review rules; 19 prior rows re-verified + 2 new + guarded-command/route-fenced safe counterparts) |
| 2026-10-06 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 21/21 | triage round — IN-PROCESS (issues #58-#61: ZITADEL CVE-2026-105207 account linking + CVE-2026-105209 enrollment target-tenant → auth-review rules; 19 prior rows re-verified + 2 new + assertion-verified/tenant-scoped safe counterparts; rows 20-21 reserved for open PR #57) |
| 2026-10-06 | llm-vuln-app | 100.00% | 100.00% | 0 | 16/16 | triage round — IN-PROCESS (issue #58: MindSearch CVE-2026-105135 model-emitted-code exec on unauth endpoint → llm-security §5 rule; 14 prior rows re-verified + 1 new + sandboxed/authenticated safe counterpart) |
| 2026-10-10 | crypto-vuln-app | 100.00% | 100.00% | 0 | 7/7 | research round — IN-PROCESS (issue #65: ToB SequenceHash multihashing → crypto-review §3 rule; 6 prior rows re-verified + 1 new + length-prefixed/domain-separated safe counterpart) |
| 2026-10-10 | gaps3-vuln-app | 100.00% | 100.00% | 0 | 24/24 | KEV backfill — IN-PROCESS (issue #62: Kestra CVE-2026-49869 suffix-match auth whitelist → auth-review §1 rule; 23 prior rows re-verified + 1 new + exact-set safe counterpart) |
| 2026-10-16 | llm-vuln-app | 100.00% | 100.00% | 0 | 16/16 | triage round — IN-PROCESS (issue #86: Archon CVE-2026-111322 bypassPermissions amplifier → llm-security §5 grep; 15 prior rows re-verified + row-15 extension, agent_exec.py config plant) |
| 2026-10-31 | supply-chain-vuln | 100.00% | 100.00% | 0 | 6/6 | e2e supply-chain round: lockfile-integrity matrix conversion (issues #95-#116 session; rows 5-6 new, row 7 caret-ranges added after phantom-triage = fixture-gap per precedent; report reformatted to SEC-N sections — scorer contract, content verbatim) |
| 2026-11-24 | decode-blobs | 100.00% | 100.00% | 0 | 7/7 | e2e decode-blobs round: new crypto-review §3.5 blob-triage capability first run — 7/7 recall incl. the Salted__+key CRITICAL chain; near-miss honored (plain-notes not reported); round surfaced 2 decoder heuristic gaps (d_url %-literal bug; d_b64 space-stripping mis-route) — both fixed + selftest re-greened same session |
| 2026-12-14 | go-vuln-app | 100.00% | 100.00% | 0 | 16/16 | go-security first-release blind round (fresh context) |
