# PSIRT-136 AI-2 claude-skills analysis — reviewer notes

Pipeline executed on branch `PSIRT-136_AI-2_claude-skills-analysis` from `main` @ dd3ecda, 2026-08-09:
`/threat-model bootstrap` (seeded with the prior pass's findings as unvalidated leads) → `/ccsec-detection` (4 researchers, 39 raw findings → 17 distinct → 14 adversarially verified → 13 after dedup) → `/triage --auto` (3 independent verifier votes per finding, precision tie-break: 11 confirmed, 2 rejected) → `/patch` (11 diffs, each independently reviewed blind: 11 ACCEPT).

Everything was re-derived from the code; nothing from the prior pass was trusted or adopted. **Static analysis only** — no code was built, run, or tested (the only interpreter use was `ast`-level syntax checking of patched files before committing). Runtime testing before deployment is strongly recommended (exercise: GET/POST/HEAD/PUT, malformed JSON to `/actuator/gateway/routes`, POST without Content-Length, idle TCP + stalled TLS connections, concurrent cross-port floods).

## Results at a glance

11 confirmed findings, all patched, all reviewer-ACCEPTed, all applied as individual commits on this branch:

| bug | id | sev | fix |
|---|---|---|---|
| bug_00 | f002 | HIGH | CVE_2022_22947 rule: validate attacker JSON, never raise |
| bug_01 | f001 | HIGH | request.py: safe Content-Length parse + 64 KB body cap |
| bug_02 | f003 | HIGH | ThreadingHTTPServer + 30 s handler timeout + TLS handshake out of accept() |
| bug_03 | f006 | HIGH | engine: per-rule exception isolation, no [None], diagnostics/banners to stderr |
| bug_04 | f007 | HIGH | device persona (Boa banner, HTTP/1.1, error pages) + log all methods incl. pre-dispatch errors |
| bug_05 | f011 | HIGH | publisher: lock + single atomic write per JSON record |
| bug_06 | f005 | MEDIUM | do_HEAD: pass the Response (was TypeError on every HEAD) |
| bug_07 | f004 | MEDIUM | CVE_2022_30023: extract password from `psd=` (was username copy-paste) |
| bug_08 | f012 | MEDIUM | CVE_2022_22947: empty 201 body via response_text (+ `is not None` check) |
| bug_09 | f013 | MEDIUM | CVE_2019_1652: split raw body first, unquote per-value (%26 truncation) |
| bug_10 | f008 | MEDIUM | readme crontab: mv+restart rotation (no record loss) + archive pruning + container_name pin |

Full detail: `TRIAGE.md` (verified findings + dropped table), `PATCHES.md` (per-diff rationale and reviewer verdicts), `VULN-FINDINGS.md` (scan output with verbatim adversarial-verification reasoning), `THREAT_MODEL.md`.

## Verdicts on the prior fully-automated pass (`prior-analysis/`)

**Findings: 11 of 12 confirmed, 1 rejected.**

- CONFIRMED (independently re-verified from code): `request.py:18` (Critical→our HIGH, merged with `request.py:19` — same root cause), `dilepis.py:109` (High), `engine.py:36` + `engine.py:52` (merged into one engine finding, re-ranked HIGH — the prior pass had the stdout-pollution half at Medium), `CVE_2022_22947.py:29` (High), `dilepis.py:48` + `dilepis.py:34` (merged into one fingerprinting/method-gap finding, re-ranked HIGH), `dilepis.py:77` (Medium), `CVE_2022_30023.py:36` (Medium), `CVE_2022_22947.py:41` (Low→our MEDIUM after threat-model-aware ranking).
- **REJECTED as a vulnerability — `Dockerfile:5` / container hardening (CWE-250).** Triage verdict false_positive (2-of-3 independent verifiers, precision policy): the request path contains no exec/eval/subprocess/file-write primitive, so the RCE precondition is purely hypothetical, and — decisively — none of the proposed controls (USER, cap_drop, no-new-privileges, read_only, limits) would protect the stated critical asset: the process must have write access to the threat-intel mount by design, so post-RCE log tampering is invariant under the proposed hardening. It remains *worthwhile hygiene* (the dissenting verifier's view has merit for a deliberately-attacked workload), but it is not tracked as a security finding here and no patch was generated. The old branch `PSIRT-136_AI-2_container-hardening` can be treated as an optional hardening PR, not a security fix; if adopted, its operational caveats in `prior-analysis/PREVIOUS_NOTES.md` §3 apply (host log dir chown to uid 10001, compose-spec version requirements, unprivileged-port sysctl).

**New findings the prior pass missed** (all confirmed 3-0 in triage): f011 concurrent-publisher JSON-line tearing (`dilepis.py:44`), f013 unquote-before-split command truncation (`CVE_2019_1652.py:42`), f008 cp-then-truncate log-rotation record loss (`readme.md:20`).

**Scanner finding rejected in triage (our own pipeline, not the prior pass):** "static D-Link TLS certificate correlates all deployments" (`dilepis.py:13`) — 3-0 false positive: the pem pair was never committed (gitignored; `ssl/` holds only `.gitkeep`), so fleet-wide byte-identical reuse is an unverifiable assumption about out-of-repo operator provisioning. **Action for operators (out-of-band):** confirm each deployment gets its own pem pair; if one pair is shared fleet-wide, the concern becomes real (Censys/Shodan cert-hash correlation) and per-deployment cert generation should be added to the deploy process.

**Prior fix branches: not adopted; none found to be wrong.** Our patches were authored and reviewed independently and then compared: `request-body-handling` (1 MB cap vs our 64 KB, also covers PUT/PATCH), `cve-2022-30023-password-capture` (identical `psd=` fix), `threaded-server-timeouts` (same ThreadingHTTPServer+timeout approach; it wraps the *listening* socket with `do_handshake_on_connect=False`, relying on lazy handshake in the handler thread — plausible, but our variant performs an explicit `do_handshake()` in `setup()` under the socket timeout, which is unambiguous about where the handshake runs), `engine-exception-isolation`, `cve-2022-22947-input-validation`, `fingerprinting-hardening` (same Boa/0.94.13 persona choice) are all directionally equivalent to ours. `container-hardening`: see rejection above. Since this branch carries equivalent-or-broader fixes for everything except container hardening, the prior `PSIRT-136_AI-2_*` fix branches can be closed once this branch merges.

## Apply-time reconciliations (diffs vs committed tree)

Six diffs touch `dilepis-image/dilepis/dilepis.py` from the same base revision, so they cannot all `git apply` cleanly in sequence. Each was applied as authored except:

1. **bug_04 vs bug_02 — duplicate `timeout` class attribute.** bug_02 sets `timeout = 30`, bug_04 sets `timeout = 10`. The committed tree keeps a single `timeout = 30` (bug_02's, validated by its reviewer); bug_04's timeout served the same purpose (bounding keep-alive occupancy) and 30 s satisfies it. If operators prefer a tighter bound, changing the one constant is safe.
2. **bug_04 `send_error` diagnostic print → stderr.** bug_04 was authored against base, where its fallback `print(f'[!] @send_error logging failed: ...')` went to stdout. After bug_03 (stdout carries only JSON records), that would reintroduce feed pollution; the committed version prints to `sys.stderr`. This is the only intentional semantic deviation from an accepted diff, and it preserves both patches' invariants.
3. **Context-line drift.** bug_03's dilepis.py hunk expects `HTTPServer(...)` in context (changed by bug_02), bug_04's import hunk expects the original import line, etc. These were resolved by applying the same logical change to the current tree (no semantic change). The inert diffs under `security-analysis/PATCHES/` remain the reviewers' verbatim-approved artifacts; the commits are the reconciled application.

Each patched Python file passed an `ast.parse` syntax check before its commit.

## Things a human reviewer should know

- **Interacting fixes.** bug_04 switches responses to HTTP/1.1 + keep-alive; bug_02's threading + timeout is what makes keep-alive safe on this server. Apply/revert them together, or at least keep bug_02 if bug_04 stays.
- **f008 (rotation) is a docs fix — the real crontab lives on deployment hosts.** Operators must update the crontab on every sensor host to the new `mv … && docker restart dilepis` form (and note the cron user needs docker rights, and `container_name: dilepis` is now pinned in docker-compose.yml). The old cp+truncate line silently destroys records in a race window.
- **Persona choice.** bug_04 hardcodes `Server: Boa/0.94.13` globally (consistent with the Tenda/D-Link personas; same choice as the prior pass). The rules' per-rule `banner` field is still unused; wiring it up for per-port personas is a possible follow-up, not a security fix.
- **Residual accepted risks** (documented in patch results): multi-connection slowloris can still consume handler threads (bounded, threaded — no longer a single-connection blind); a GET with a body on a keep-alive connection desyncs to a logged 400; deep behavioral fingerprints (header ordering, TCP quirks) are out of scope for a Python honeypot.
- **Threat-model open questions for the owner** (THREAT_MODEL.md §6): where do the TLS pems come from at deploy time and are they per-deployment (see cert note above); what Python version will future base images ship (`ssl.wrap_socket` was removed in 3.12 — our bug_02 patch removes that dependency); what parses dilepis.json downstream and how does it handle historical non-JSON lines; is the sensor host shared with other infrastructure.
- **No cross-repo fixes needed.** The project is pure Python stdlib (no requirements.txt; the Dockerfile pip line is commented out). The only fix touching anything outside this repo's code is f008's host crontab, which is documented in this repo's readme and fixed there.

## Coverage check (deliverable 4)

Every finding in TRIAGE.json is accounted for:
- f001, f002, f003, f004, f005, f006, f007, f008, f011, f012, f013 — fixed by commits `PSIRT-136 AI claude-skills analysis: fix bug_00..bug_10` on this branch (diffs also preserved under `security-analysis/PATCHES/bug_NN/`).
- f009 (container hardening) — false positive per triage; explained above; no patch by design.
- f010 (static TLS certificate) — false positive per triage; explained above; operator action item recorded.
