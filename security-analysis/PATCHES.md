# Candidate Patches

> **Static review only.** These diffs were authored and reviewed by
> independent agents reading source. They were NOT compiled, run, or
> re-attacked. Read each diff yourself before applying — see
> `docs/skills/patching.md#reviewing-generated-patches` for what to look for.

**Input:** results/secres-dilepis/20260809T185141Z/TRIAGE.json · **Repo:** /home/nozomi/github_repos/_skills_fleet_worktrees/secres-dilepis · 11 findings → 11 diffs

**Apply-order note:** bugs 02, 03, 04, 05, 06, 08 all touch `dilepis-image/dilepis/dilepis.py` from the same base revision; applying more than one requires conflict resolution on overlapping context (the hunks themselves are logically independent).

---

## bug_00: [HIGH] Malformed JSON in CVE-2022-22947 POST evades or corrupts detection  (f002)

`dilepis-image/dilepis/detection/rules/CVE_2022_22947.py:29` · detection_evasion_unvalidated_json · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 8/10
**Diff:** `PATCHES/bug_00/patch.diff` (1 hunk, ~30 lines)

**Rationale:** parse_request assumed a well-formed exploit body. The patch wraps json.loads in try/except (TypeError/ValueError/RecursionError) and isinstance-guards every level (dict body, list filters, dict entries, dict args, str value). Well-formed exploits take the identical path; malformed path-matching POSTs fall through to the existing Veredict.ERROR report instead of raising.
**Variants checked:** only json.loads on attacker input in the codebase; other rules regex request.path. engine.py's broad except is f006, untouched.
**Bypass considered:** deep-nested JSON (RecursionError caught), non-dict args, non-str value, filters-as-str — all guarded.

---

## bug_01: [HIGH] Unvalidated Content-Length: crash-evades logging, unbounded read blinds port  (f001)

`dilepis-image/dilepis/request.py:18` · detection_evasion_unhandled_exception_and_unbounded_allocation · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 8/10
**Diff:** `PATCHES/bug_01/patch.diff` (2 hunks, ~20 lines)

**Rationale:** try/except around int(Content-Length) (missing/non-numeric → 0) plus min/max clamp to 64 KB rejects negatives and bounds memory. Every accepted POST now reaches the engine and emits its record; byte-identical post_body for well-formed exploit traffic.
**Variants checked:** only int()-on-header and rfile.read call sites in the codebase.
**Bypass considered:** '+'/whitespace CL (clamped), huge CL (clamped), -1 (→0), hex/float (→0). Underdelivered body still blocks pending the bug_02 timeout patch (explicitly deferred).

---

## bug_02: [HIGH] No socket timeout on single-threaded servers; idle connection blinds port  (f003)

`dilepis-image/dilepis/dilepis.py:109` · honeypot_blinding_missing_timeouts · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 8/10
**Diff:** `PATCHES/bug_02/patch.diff` (5 hunks, ~60 lines)

**Rationale:** timeout=30 class attribute (applied by StreamRequestHandler.setup); HTTPServer → ThreadingHTTPServer; TLS via SSLContext with do_handshake_on_connect=False in a get_request override, handshake performed in the per-connection handler thread under the timeout. Also retires deprecated ssl.wrap_socket.
**Variants checked:** both HTTP and HTTPS listeners covered; commented-out dead code untouched; body reads bounded transitively.
**Bypass considered:** idle TCP/stalled ClientHello/declared-CL-no-body all time out in their own thread. Residual: multi-connection slowloris — bounded thread growth under threading, accepted.

---

## bug_03: [HIGH] Engine error path returns [None] and prints non-JSON to stdout  (f006)

`dilepis-image/dilepis/detection/engine.py:51` · detection_evasion_log_feed_corruption · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 8/10
**Diff:** `PATCHES/bug_03/patch.diff` (4 hunks, ~55 lines)

**Rationale:** per-rule try/except (one failing rule no longer skips the rest, 'unknown' always runs); diagnostics to stderr; synthesized ERROR fallback so scan() never returns [None]; startup/shutdown banners in dilepis.py routed to stderr. stdout now carries only JSON records.
**Variants checked:** every print() in the codebase enumerated and classified.
**Bypass considered:** request whose get_dict() raises — fallback path itself guarded; worst case a minimal ERROR dict that survives process_request and json.dumps.

---

## bug_04: [HIGH] Python stdlib Server banner, error pages, and unlogged HTTP methods  (f007)

`dilepis-image/dilepis/dilepis.py:34` · honeypot_fingerprinting_stdlib_defaults_and_method_gap · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 7/10
**Diff:** `PATCHES/bug_04/patch.diff` (5 hunks, ~110 lines)

**Rationale:** Boa/0.94.13 persona banner (version_string override), HTTP/1.1 with accurate Content-Length + timeout=10 keep-alive bound, embedded-style error pages, do_PUT/do_PATCH/do_OPTIONS/do_TRACE routed through process_request with a body-drain helper, and a send_error override publishing a 'protocol_error' ERROR record for request classes rejected before dispatch.
**Variants checked:** single handler class shared by all listeners; rules' banner fields all None and unread; all rule response bodies are bytes.
**Bypass considered:** arbitrary methods and garbage request lines now logged; residual gaps stated (GET-with-body desync → logged 400; deep behavioral fingerprints out of scope).

---

## bug_05: [HIGH] Concurrent publisher prints from port threads can interleave JSON lines  (f011)

`dilepis-image/dilepis/dilepis.py:44` · concurrency_log_feed_corruption · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 8/10
**Diff:** `PATCHES/bug_05/patch.diff` (2 hunks, ~15 lines)

**Rationale:** module-level PUBLISHER_LOCK plus a single sys.stdout.write(json.dumps(data) + '\n') + flush inside the lock. Each record is exactly one atomic JSON line.
**Variants checked:** other stdout writers are f006's scope.
**Bypass considered:** simultaneous >8 KB records from two port threads — serialized; json.dumps raise — nothing partial emitted, lock released by context manager.

---

## bug_06: [MEDIUM] do_HEAD always crashes; HEAD requests get no response ever  (f005)

`dilepis-image/dilepis/dilepis.py:77` · honeypot_fingerprinting_head_handler_bug · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 9/10
**Diff:** `PATCHES/bug_06/patch.diff` (1 hunk, 4 lines)

**Rationale:** capture the Response from process_request('HEAD') and pass it to prepare_response_headers, exactly mirroring do_GET minus the body write.
**Variants checked:** all other do_* handlers already pass custom_resp.
**Bypass considered:** the TypeError is unreachable — the only zero-argument call site was removed.

---

## bug_07: [MEDIUM] Password field extracted with username regex; passwords never captured  (f004)

`dilepis-image/dilepis/detection/rules/CVE_2022_30023.py:36` · intel_corruption_wrong_extraction_regex · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 9/10
**Diff:** `PATCHES/bug_07/patch.diff` (1 hunk, 2 lines)

**Rationale:** one-line regex fix: r'psd=(.*?)(?:&|$)' — the Tenda HG9 formLogin password parameter used by the real device and all public PoCs.
**Variants checked:** no sibling rule shares the copy-paste; CVE_2019_1652's hardcoded empty credentials are a separate concern.
**Bypass considered:** reordered/absent/empty psd parameter all behave sensibly (password stays None rather than falsified).

---

## bug_08: [MEDIUM] Sets report.text instead of response_text; 201 reply carries index.html body  (f012)

`dilepis-image/dilepis/detection/rules/CVE_2022_22947.py:41` · intel_corruption_wrong_report_field · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 8/10
**Diff:** `PATCHES/bug_08/patch.diff` (2 hunks, ~15 lines)

**Rationale:** report.response_text = b'' (empty 201 body matching real Spring Cloud Gateway) plus the required companion change in dilepis.py (`if custom_text:` → `if custom_text is not None:`) since b'' is falsy and would otherwise be discarded.
**Variants checked:** all other response_text writers are non-empty bytes — unaffected by the relaxed check; None path unchanged.
**Bypass considered:** well-formed exploit now yields 201 + empty body and a record without the stray text key.

---

## bug_09: [MEDIUM] unquote before field-splitting truncates captured commands containing %26  (f013)

`dilepis-image/dilepis/detection/rules/CVE_2019_1652.py:42` · intel_corruption_decode_order_bug · owner: Javier Rascon
**Status:** static_review_only · review ACCEPT · style 9/10
**Diff:** `PATCHES/bug_09/patch.diff` (1 hunk, ~15 lines)

**Rationale:** split fields on the raw encoded body first, then unquote only the captured value before the inner command regex — the same order as CVE_2023_1389.py. Kept unquote (not unquote_plus) for consistency.
**Variants checked:** only this rule combined unquote with field splitting in the wrong order.
**Bypass considered:** literal unencoded & (would break the real device too), double-encoding, %29%27 inside commands (pre-existing inner-regex behavior).

---

## bug_10: [MEDIUM] cp-then-truncate rotation loses detection records in race window  (f008)

`readme.md:20` · log_rotation_race_record_loss · owner: Javier Rascon (host crontab — coordinate with sensor-deployment operator)
**Status:** static_review_only · review ACCEPT · style 8/10
**Diff:** `PATCHES/bug_10/patch.diff` (2 hunks, ~20 lines)

**Rationale:** replace cp+truncate with atomic mv + docker restart (O_APPEND writer follows the renamed inode; the restart reopens a fresh file — no committed record can be lost), add a 30-day archive-pruning cron line, and pin container_name: dilepis so the cron command resolves.
**Variants checked:** only readme.md had the copytruncate pattern.
**Bypass considered:** POSIX walk of every flush instant — each record lands in exactly one file. Disclosed tradeoff: ~10 s listening gap per rotation; crontab user needs docker rights.

---

## Skipped

_None — all 11 confirmed findings received diffs. (Triage false positives f009 and f010 were not patched by design.)_
