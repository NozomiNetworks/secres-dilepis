# Triage Report

13 in -> 0 duplicates, 2 false positives, 11 confirmed (6 high / 5 med / 0 low), 0 need manual test.

Context: auto (environment and threat model taken from this run's THREAT_MODEL.md: internet-facing honeypot; assets are detection-log completeness/integrity, detection continuity, covertness, host/container integrity); scoring = derived HIGH/MEDIUM/LOW; 3-vote verification, precision tie-break.

## Act on these

### [HIGH] Malformed JSON in CVE-2022-22947 POST evades or corrupts detection  (f002)
`dilepis-image/dilepis/detection/rules/CVE_2022_22947.py:29` | detection_evasion_unvalidated_json | claimed HIGH (alignment +5) | confidence 9.0/10
**Owner:** top committer: Javier Rascon (4/4 recent commits on CVE_2022_22947.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (2):**
- Reach port 80 (internet-exposed by design)
- POST to /actuator/gateway/routes* with any of: non-JSON body, JSON missing `filters`, non-dict filter entries, or AddResponseHeader filter without args.value — trivially craftable
**Threat-model match:** T3 (detection/log evasion); also T6 (non-JSON stdout pollution)
**Why:** `json.loads`, dict indexing, `.get` on list items, and `re.findall` on a possibly-None value run with zero validation on attacker POST bodies. Any of four trivially crafted malformed bodies raises, is caught only by engine.py:51-52 which prints a non-JSON line into the dilepis.json product and aborts remaining rules; depending on glob-derived rule order the event is either misclassified as UNKNOWN or engine.py:55 returns [None], crashing dilepis.py:58 so no record is emitted at all. A single unauthenticated POST defeats the one rule built to catch this CVE.
**Reachability evidence:** dilepis-image/dilepis/dilepis.py:56

### [HIGH] Unvalidated Content-Length: crash-evades logging, unbounded read blinds port  (f001)
`dilepis-image/dilepis/request.py:18` | detection_evasion_unhandled_exception_and_unbounded_allocation | claimed HIGH (alignment +2) | confidence 9.0/10
**Owner:** top committer: Javier Rascon (4/4 recent commits on request.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (2, alternative paths):**
- (evasion) POST with missing or non-numeric Content-Length — trivially craftable
- (blinding) POST with large/-1 Content-Length or withheld body bytes — single request, no race
**Threat-model match:** T3 (detection/log evasion) and T4 (blinding via unbounded Content-Length reads)
**Why:** `int(Content-Length)` at request.py:18 executes at dilepis.py:54, before Engine.scan's try/except, so the exception fires before any detection record is emitted and the attacker's request vanishes from the log (e.g. chunked-encoding POST exploits). request.py:19 then reads an unbounded attacker-declared length on a non-threading HTTPServer with no timeout, so one connection stalls the port's single listener thread indefinitely; -1/multi-GB bodies cause read-until-EOF or unbounded double-buffering with no compose mem_limit.
**Reachability evidence:** dilepis-image/dilepis/dilepis.py:54, dilepis-image/dilepis/dilepis.py:87

### [HIGH] No socket timeout on single-threaded servers; idle connection blinds port  (f003)
`dilepis-image/dilepis/dilepis.py:109` | honeypot_blinding_missing_timeouts | claimed HIGH (alignment 0) | confidence 9.0/10
**Owner:** top committer: Javier Rascon (5/5 recent commits on dilepis.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (1):**
- Open a TCP connection to one of the exposed listener ports (80/443/37215) — true by design
**Threat-model match:** T4 (honeypot blinding via idle connections on timeout-less single-threaded listeners)
**Why:** Synchronous HTTPServer per port, handler never sets `timeout`, so an idle connection blocks readline() forever, stalling the port's only serving thread; on HTTPS the TLS handshake blocks inside accept() itself. No timeout, keepalive, healthcheck, or watchdog exists anywhere; entrypoint.sh/compose only restart on process exit, which never happens. One packet-less connection permanently blinds a detection port.
**Reachability evidence:** dilepis-image/dilepis/dilepis.py:109

### [HIGH] Engine error path returns [None] and prints non-JSON to stdout  (f006)
`dilepis-image/dilepis/detection/engine.py:51` | detection_evasion_log_feed_corruption | claimed MEDIUM (alignment -1: understated) | confidence 8.3/10
**Owner:** top committer: Javier Rascon (6/6 recent commits on engine.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (1 real):**
- A loaded rule whose parse_request raises on attacker input — satisfied today by CVE_2022_22947's unguarded json.loads
**Threat-model match:** T6 (non-JSON stdout pollution); also T3 (detection evasion)
**Why:** The loop-wide except prints a bare diagnostic to the same stdout that publisher() and entrypoint.sh use to build the JSONL product, and aborts the rule loop; depending on unsorted glob() rule order the request is either never logged (detections=[None] -> None.get() crash at dilepis.py:58) or downgraded to UNKNOWN. Base MEDIUM raised one step to HIGH by the dual threat-model match — the precondition is satisfied in the shipped default rule set.
**Reachability evidence:** dilepis-image/dilepis/dilepis.py:56

### [HIGH] Python stdlib Server banner, error pages, and unlogged HTTP methods  (f007)
`dilepis-image/dilepis/dilepis.py:34` | honeypot_fingerprinting_stdlib_defaults_and_method_gap | claimed MEDIUM (alignment -1: understated) | confidence 8.3/10
**Owner:** top committer: Javier Rascon (5/5 recent commits on dilepis.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (effectively 0):**
- Any single request reveals the stdlib Server banner; any non-implemented method (PUT/OPTIONS/TRACE) or malformed request line is answered by stdlib error pages and never logged
**Threat-model match:** T5 (fingerprinting); secondary T3 (detection evasion via unsupported methods)
**Why:** server_version/sys_version/error_message_format are never overridden, so every response carries `Server: BaseHTTP/0.6 Python/3.x` while the honeypot masquerades as embedded devices (the per-rule `banner` field is assigned but never read). Methods without do_* handlers bypass process_request entirely — no detection record. A single request unmasks the honeypot; PUT-delivered exploits are invisible. Both formula columns land at HIGH with dual threat matches.
**Reachability evidence:** dilepis-image/dilepis/dilepis.py:109

### [HIGH] Concurrent publisher prints from port threads can interleave JSON lines  (f011)
`dilepis-image/dilepis/dilepis.py:44` | concurrency_log_feed_corruption | claimed MEDIUM (alignment -1: understated) | confidence 8.0/10
**Owner:** top committer: Javier Rascon (5/5 recent commits on dilepis.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (3, all attacker-satisfiable):**
- Concurrent requests to at least two distinct listener ports (80/443/37215 all active by default)
- A record >8 KB (attacker fully controls record size via path/headers/body) or winning a tight timing window
- Timing race lands (probabilistic per attempt; unauthenticated retries unlimited and free)
**Threat-model match:** T6 (feed corruption) / T3 (masking own exploitation records)
**Why:** publisher() prints to a shared block-buffered stdout with no lock from three per-port threads. Records embed verbatim attacker-controlled path/headers/body, so a record can exceed the 8 KB TextIOWrapper chunk, forcing a GIL-releasing raw write mid-print; a concurrent thread's record interleaves, producing merged non-JSON lines that destroy records in the detection feed — attacker-triggerable to mask their own exploitation records. Base MEDIUM raised one step by the direct T6/T3 hit.
**Reachability evidence:** dilepis-image/dilepis/dilepis.py:44

### [MEDIUM] do_HEAD always crashes; HEAD requests get no response ever  (f005)
`dilepis-image/dilepis/dilepis.py:77` | honeypot_fingerprinting_head_handler_bug | claimed MEDIUM (alignment 0) | confidence 9.0/10
**Owner:** top committer: Javier Rascon (5/5 recent commits on dilepis.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (1):**
- Send a single well-formed HEAD request
**Threat-model match:** T5 (honeypot fingerprinting via protocol-level tells)
**Why:** do_HEAD calls prepare_response_headers() without the required argument, so every HEAD request raises TypeError after the detection is published and the connection closes with zero response bytes — a deterministic one-request honeypot-fingerprint oracle (real devices answer HEAD normally). Impact caps at covertness loss since the detection record is still published, hence MEDIUM despite trivial exploitability.
**Reachability evidence:** dilepis-image/dilepis/dilepis.py:109

### [MEDIUM] Password field extracted with username regex; passwords never captured  (f004)
`dilepis-image/dilepis/detection/rules/CVE_2022_30023.py:36` | intel_corruption_wrong_extraction_regex | claimed MEDIUM (alignment 0) | confidence 8.7/10
**Owner:** top committer: Javier Rascon (3/3 recent commits on CVE_2022_30023.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (2):**
- A POST reaches /boaform/admin/formLogin on port 80 (routine attacker traffic)
- Consumer relies on the structured password field rather than re-parsing the raw post_body (which contains the real password)
**Threat-model match:** T6 (falsified extraction fields)
**Why:** Line 36 is a verbatim copy of the line-32 username regex, so report.password always duplicates the username on every LOGIN capture; no psd= pattern exists anywhere in the repo. Impact is a passive data-quality defect on one rule's structured fields with raw data recoverable — base LOW raised one step to MEDIUM by the direct T6 match.
**Reachability evidence:** dilepis-image/dilepis/detection/engine.py:38, dilepis-image/dilepis/dilepis.py:56

### [MEDIUM] Sets report.text instead of response_text; 201 reply carries index.html body  (f012)
`dilepis-image/dilepis/detection/rules/CVE_2022_22947.py:41` | intel_corruption_wrong_report_field | claimed LOW (alignment -1: understated) | confidence 8.0/10
**Owner:** top committer: Javier Rascon (4/4 recent commits on CVE_2022_22947.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 2, FP: 1, CV: 0}
**Preconditions (2):**
- Well-formed CVE-2022-22947 exploit POST
- Attacker compares the 201-with-index.html body against a real Spring Cloud Gateway's empty 201
**Threat-model match:** T5 (fingerprinting); secondary T6
**Why:** `text` is a dead field — process_request only consumes response_text/response_code/response_headers, and the same rule's GET branch uses response_text correctly, confirming a wrong-field bug. The exploit-success reply is 201 with the default index.html body, a detectable deviation, and the stray `text` key leaks into the record schema. Dissenting vote argued the wire delta from this line alone is nil (the 201-with-HTML behavior stems from the global default-page design); majority holds the bug is real. Base LOW raised to MEDIUM by the T5 match.
**Reachability evidence:** dilepis-image/dilepis/detection/rules/CVE_2022_22947.py:41, dilepis-image/dilepis/detection/report.py:21

### [MEDIUM] unquote before field-splitting truncates captured commands containing %26  (f013)
`dilepis-image/dilepis/detection/rules/CVE_2019_1652.py:42` | intel_corruption_decode_order_bug | claimed LOW (alignment -1: understated) | confidence 7.7/10
**Owner:** top committer: Javier Rascon (1/1 commits on CVE_2019_1652.py); no CODEOWNERS entry
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (2):**
- Attacker traffic matches the rule (POST to /certificate_handle2.htm?type=N on port 80)
- The injected command contains %26 (e.g. &&-chained droppers — the dominant real-world payload class; no attacker awareness required)
**Threat-model match:** T6 (falsified extraction fields)
**Why:** The rule unquotes the whole body before splitting on `&`, so encoded `&&` truncates the common_name capture before the closing `)'`; the inner regex fails and the command is logged as `''` — systematically, for exactly the most valuable payload class. The correct isolate-then-decode order exists in-repo (CVE_2023_1389.py). Raw post_body remains recoverable, capping severity at MEDIUM.
**Reachability evidence:** dilepis-image/dilepis/detection/rules/CVE_2019_1652.py:42

### [MEDIUM] cp-then-truncate rotation loses detection records in race window  (f008)
`readme.md:20` | log_rotation_race_record_loss | claimed MEDIUM (alignment 0) | confidence 7.0/10
**Owner:** top committer: Javier Rascon (2/2 recent commits on readme.md); no CODEOWNERS entry — fix lives in the documented host crontab, coordinate with sensor-deployment operator
**Verdict:** exploitable, votes {TP: 3, FP: 0, CV: 0}
**Preconditions (2-4 depending on scenario):**
- Documented crontab installed on the host (mandatory deployment step)
- A record flushes during the ms-scale cp-to-truncate window (organic: traffic-coincident)
- (targeted evasion) attacker knows the publicly documented schedule and wins the ms-scale race — probabilistic across 2-hour cycles
**Threat-model match:** T3 (log evasion via timing against the rotation window); secondary T6
**Why:** The crontab does cp then `>` truncate on a file the honeypot holds open O_APPEND with per-record flushes; anything flushed between cp's final read and the truncate is destroyed from both archive and live file — the classic copytruncate race, recurring 12x/day forever on a publicly documented schedule. The window is deterministic; loss is traffic-coincident, keeping this at MEDIUM.
**Reachability evidence:** readme.md:20

## Dropped

| id | title | file:line | why dropped |
|---|---|---|---|
| f009 | Root container with pivot tooling and writable host threat-intel mount | docker-compose.yml:10 | false_positive (2-1 split, precision policy): refute_reasons implausible_trigger + not_actionable, exclusion rule 12 — no exec/file-write primitive exists in the request path, and the proposed hardening (USER, cap_drop, read_only, no-new-privileges) would not protect the threat-intel mount the process must write by design. Still worthwhile hygiene; tracked in NOTES, not as a vulnerability. |
| f010 | Static D-Link persona TLS certificate correlates all honeypot deployments | dilepis-image/dilepis/dilepis.py:13 | false_positive (3-0): refute_reason doesnt_exist, exclusion rule 8 — the pem pair was never committed (ssl/ holds only .gitkeep, *.pem gitignored); fleet-wide byte-identical reuse is an unverifiable assumption about out-of-repo operator provisioning (trusted build input). Operators should confirm per-deployment certs out-of-band. |
