# Threat Model: Dilepis HTTP honeypot (secres-dilepis)

## 1. System context

Dilepis is a small (~500 LOC, pure Python 3 standard library) HTTP/HTTPS honeypot built by Nozomi Networks Security Research, based on Alexey Kleymenov's Super Simple HTTP Honeypot. It impersonates vulnerable IoT/router devices (TP-Link Archer, Cisco RV320/RV325, D-Link, Tenda HG9, Huawei HG532) and Spring Cloud Gateway, detecting known exploit attempts against eight CVE-specific detection rules plus basic-fingerprinting and unknown-request fallbacks, and extracting the command the attacker tried to inject. Each detection rule declares a port; the engine spawns one synchronous `http.server.HTTPServer` per distinct port (80, 443 with TLS, 37215).

It runs in a Docker container (ubuntu:22.04, as root) deliberately exposed to the internet, writing JSON-lines detection records to stdout, which `entrypoint.sh` appends to a host-bind-mounted log file (`/home/ubuntu/honeypot/logs/dilepis.json`) consumed by downstream threat-intelligence tooling; a host crontab rotates the file every two hours. There are no third-party Python dependencies (the `pip install` line in the Dockerfile is commented out).

Unusually for a threat model, the "users" of the network surface are attackers by design. The security properties that matter are therefore: (1) the host/container must not be compromised by the traffic the honeypot invites, (2) detection and logging must not be evadable, blindable, or corruptible, and (3) the honeypot must not be trivially fingerprintable, or it loses its intelligence value.

## 2. Assets

| asset | description | sensitivity |
|---|---|---|
| Threat-intel log integrity & completeness (dilepis.json) | JSON-lines feed of exploitation/fingerprinting/login detections; the product of the system, parsed line-by-line by downstream TI tooling | high |
| Detection continuity / availability | Listeners on 80/443/37215 must keep accepting and classifying traffic; a blinded port silently loses intel | high |
| Honeypot covertness | Value depends on attackers/scanners believing this is a real embedded device, not a Python honeypot | medium |
| Host/container integrity | Internet-facing parser process running as container root with pivot tooling and a rw host mount | critical |
| Captured attacker data fidelity | Extracted commands and credentials must be accurate to be actionable intel | medium |

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
| Unauthenticated HTTP listeners (ports 80, 37215) | `http.server.HTTPServer`, one synchronous thread per port, handlers for GET/POST/HEAD/DELETE only, no timeouts (`dilepis-image/dilepis/dilepis.py:34-116`) | internet attacker → application logic | Threat-intel log integrity & completeness (dilepis.json), Detection continuity / availability, Honeypot covertness, Host/container integrity |
| Unauthenticated HTTPS listener (port 443) | `ssl.wrap_socket` on the listening socket, blocking handshake inside the accept loop, D-Link persona certificate expected in `ssl/` (not committed) (`dilepis-image/dilepis/dilepis.py:109-116`) | internet attacker → TLS stack → application logic | Detection continuity / availability, Honeypot covertness, Host/container integrity |
| POST body parsing | `int(Content-Length)` then unbounded blocking `rfile.read()`; latin-1 decode; per-rule regex extraction; the CVE_2022_22947 rule runs `json.loads` + nested dict access on attacker bytes (`dilepis-image/dilepis/request.py:17-20`, `dilepis-image/dilepis/detection/rules/CVE_2022_22947.py:29-41`) | attacker bytes → parser / process memory | Threat-intel log integrity & completeness (dilepis.json), Detection continuity / availability, Captured attacker data fidelity |
| Log pipeline (stdout → dilepis.json → host mount → TI consumers) | `publisher()` writes `json.dumps` records to stdout; the same stream also receives startup banners and raw exception messages; entrypoint appends everything to the host-mounted file (`dilepis-image/dilepis/dilepis.py:38-45`, `dilepis-image/dilepis/detection/engine.py:52`, `dilepis-image/entrypoint.sh:7`) | attacker-influenced log content → downstream threat-intel parsers | Threat-intel log integrity & completeness (dilepis.json), Captured attacker data fidelity |
| Container/deployment config | Dockerfile: root user, rsync+openssh-client installed, ubuntu:22.04; docker-compose: no cap_drop / no-new-privileges / read_only / mem / pid limits, rw host bind mount, restart:always (`dilepis-image/Dockerfile`, `docker-compose.yml`) | compromised container process → container root → host log dir | Host/container integrity, Threat-intel log integrity & completeness (dilepis.json) |
| Supply chain / rule plugin loading | Unpinned base image and apt packages at build; `importlib` auto-imports every `detection/rules/*.py` baked into the image at startup (`dilepis-image/dilepis/detection/engine.py:15-31`) | build-time inputs → runtime process | Host/container integrity, Threat-intel log integrity & completeness (dilepis.json) |

## 4. Threats

| id | threat | actor | surface | asset | impact | likelihood | status | controls | evidence |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Container compromise and host pivot: a code-execution bug in the internet-facing stack (CPython http.server/ssl, or future rule code) yields container root with ssh/rsync pivot tooling and rw access to the host threat-intel log directory | remote_unauth | Container/deployment config; Unauthenticated HTTP listeners (ports 80, 37215); Unauthenticated HTTPS listener (port 443) | Host/container integrity | critical | rare | unmitigated | pure-stdlib Python code (no native parsers, no eval/exec/pickle on attacker data) makes initial RCE hard | PRIOR-11 |
| T2 | Supply-chain compromise: unpinned ubuntu:22.04 base image and unpinned apt packages (plus the auto-imported rule plugin mechanism) let a poisoned upstream artifact execute inside the internet-facing container at build/startup | supply_chain | Supply chain / rule plugin loading | Host/container integrity | critical | rare | unmitigated | no third-party pip dependencies at all (pip install commented out) sharply limits the surface | |
| T3 | Detection/log evasion via crafted malformed requests that raise unhandled exceptions before a detection record is emitted (missing/garbage Content-Length, malformed rule payloads, engine-wide exception abort) | remote_unauth | POST body parsing; Unauthenticated HTTP listeners (ports 80, 37215) | Threat-intel log integrity & completeness (dilepis.json) | high | almost_certain | unmitigated | none | PRIOR-01, PRIOR-03, PRIOR-04 |
| T4 | Honeypot blinding via resource exhaustion: idle connections stall the single-threaded no-timeout accept loop (including the blocking TLS handshake), unbounded Content-Length reads exhaust memory, and any crash triggers a 1-minute-blind restart loop | remote_unauth | Unauthenticated HTTP listeners (ports 80, 37215); Unauthenticated HTTPS listener (port 443); POST body parsing | Detection continuity / availability | high | almost_certain | unmitigated | restart:always in docker-compose recovers crashes after ~1 min but does not help stalled sockets | PRIOR-02, PRIOR-08 |
| T5 | Honeypot fingerprinting: protocol-level tells (stock Python Server banner, stdlib 501/400 error pages, HTTP/1.0 protocol version, HEAD connection-reset oracle, wrong 201 body, 200+empty page for every unknown path) let scanners identify and avoid the honeypot | remote_unauth | Unauthenticated HTTP listeners (ports 80, 37215); Unauthenticated HTTPS listener (port 443) | Honeypot covertness | medium | almost_certain | unmitigated | per-CVE mimicry response bodies exist for some rules; rules' banner field exists but is never wired up | PRIOR-05, PRIOR-06, PRIOR-07, PRIOR-12 |
| T6 | Threat-intel corruption: non-JSON diagnostic output on stdout salts the JSON-lines feed on attacker demand, and extraction defects (password copy-paste bug, path-as-command fallback) systematically falsify captured data | remote_unauth | Log pipeline (stdout → dilepis.json → host mount → TI consumers); POST body parsing | Captured attacker data fidelity; Threat-intel log integrity & completeness (dilepis.json) | medium | likely | unmitigated | json.dumps escaping protects individual records from newline injection | PRIOR-09, PRIOR-10, 2fc7bfa, f259c0e |
| T7 | Threat-intel poisoning: an attacker who has identified the honeypot deliberately floods it with fabricated exploit traffic (fake commands, fake credentials) to pollute the downstream TI feed or trigger false attribution | remote_unauth | Log pipeline (stdout → dilepis.json → host mount → TI consumers) | Captured attacker data fidelity | medium | possible | unmitigated | none (no rate limiting or source reputation; records carry client IP for downstream filtering) | |
| T8 | Host disk exhaustion via log flooding: every request (including UNKNOWN noise) appends to the host-mounted dilepis.json with no size cap and only a 2-hourly crontab rotation, letting a request flood fill the host volume | remote_unauth | Log pipeline (stdout → dilepis.json → host mount → TI consumers); Unauthenticated HTTP listeners (ports 80, 37215) | Detection continuity / availability | medium | possible | unmitigated | 2-hourly crontab truncation on the host bounds the window | |

## 5. Deprioritized

| threat | reason |
|---|---|
| Source-IP spoofing of logged client_ip | Detections require a completed TCP handshake; blind spoofing is impractical on the modern internet |
| ReDoS in rule regexes | All patterns reviewed (country=, pingAddr=, common_name=, NewStatusURL, exec) are linear with no nested quantifiers; no catastrophic-backtracking construction found |
| Weak/deprecated TLS configuration (ssl.wrap_socket, permissive ciphers) | Weak TLS is plausible mimicry for an embedded-device persona; the real issue is operational (ssl.wrap_socket is removed in Python ≥ 3.12, and missing key/cert files crash startup) — tracked as an open question, not a threat |
| Hard-coded fake credentials in CVE-2019-1653 response (USERNAME=root/PASSWD=adminadmin123) | Deliberate deception content, not a secret |
| Elevation of privilege within the application | No auth, roles, or privilege tiers exist in the app; elevation is only meaningful at the container boundary (covered by T1) |
| Malicious rule plugin injection at runtime | glob/importlib only loads files baked into the image; writing them requires container compromise first (covered by T1/T2) |
| Repudiation as a distinct category | Attackers acting without attributable logs is the core of T3; no separate multi-user audit-trail concern exists |

## 6. Open questions

- Where do the TLS key/cert (`ssl/dlink_key.pem`, `ssl/dlink_certificate.pem`) come from at deploy time? They are not in the repo; if absent, `main()` crashes at startup and **all** listeners die (not just 443). Is the same D-Link certificate reused across sensor deployments (a cross-deployment fingerprint)?
- What Python version does the deployed image actually get? `ubuntu:22.04` currently ships 3.10, where `ssl.wrap_socket` still works; an unpinned base-image bump to a distro with Python ≥ 3.12 would break startup.
- What parses `dilepis.json` downstream, and how does it handle non-JSON lines or the 2-hourly truncation race (`cp` + `> file` in crontab can lose records written between the two commands)?
- Is honeypot fingerprintability an accepted risk, or is persona fidelity (Server banners, error pages, per-rule `banner` field) worth engineering effort?
- Is the host that runs this container shared with other honeypot/sensor infrastructure (raises the stakes of T1)?
- Is DoS/blinding (T4) considered acceptable operational risk, given a fleet of sensors, or must each node resist single-connection stalls?

## 7. Provenance

- mode: bootstrap
- date: 2026-08-09
- target: /home/nozomi/github_repos/_skills_fleet_worktrees/secres-dilepis @ dd3ecda
- inputs: --vulns prior-analysis/SECURITY_FINDINGS.md (12 findings from unvalidated PSIRT-136_AI-2 pass; treated as leads, not confirmations) + git-log mining
- owner: unset

## 8. Recommended mitigations

| mitigation | threat_ids | closes_class | effort |
|---|---|---|---|
| Fail-open logging: per-rule try/except in the engine plus a top-level catch in the request handler that always emits a JSON record (verdict ERROR) for every received request | T3, T6 | yes | S |
| ThreadingHTTPServer (or thread-per-connection) with socket/handler timeouts on all ports, and a sanity cap on attacker-declared Content-Length before reading | T4, T8 | yes | S |
| One consistent embedded-device persona: override Server banner and error pages, set protocol_version HTTP/1.1, implement/repair all methods (incl. HEAD) so no stdlib default ever reaches the attacker | T5 | partial | M |
| Keep stdout strictly JSON-lines: route all diagnostics to stderr; fix the password-extraction regex; validate emitted record schema | T6 | yes | S |
| Run container as non-root with cap_drop ALL, no-new-privileges, read-only rootfs, mem/pid limits; drop rsync/openssh-client from the image | T1 | partial | M |
| Pin the base image by digest and apt package versions; review rule files as code (they auto-execute at startup) | T2 | partial | S |
