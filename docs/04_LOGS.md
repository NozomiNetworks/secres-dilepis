# Logs

Every detection is written to stdout as one JSON line. The container's entrypoint appends stdout to `/dilepis/logs/dilepis.json`; operational messages go to stderr and stay out of the file.

## Record fields

Each record merges the rule's report with the request data:

| Field                               | Source  | Meaning                                                                                |
|-------------------------------------|---------|----------------------------------------------------------------------------------------|
| `veredict`                          | Report  | `FINGERPRINTING`, `EXPLOITATION`, `LOGIN`, `UNKNOWN`, `DISCARD` or `ERROR`.            |
| `rule`                              | Rule    | Rule name (module file name by default).                                               |
| `title`, `description`, `tags`      | Rule    | Rule metadata; `tags` is omitted when empty.                                           |
| `cve` / `exploit_ref`               | Rule    | `exploit_ref` is present on `EXPLOITATION` verdicts.                                   |
| `command`                           | Report  | Extracted command. Empty string on `EXPLOITATION` when nothing was extracted.          |
| `user`, `password`                  | Report  | Set by rules that use `Route(user=..., password=...)`.                                 |
| `response_code`, `response_headers` | Report  | The answer sent for this request.                                                      |
| `error`                             | Report  | Exception message, verdict `ERROR` only.                                               |
| `client_ip`, `dst_port`, `tls`      | Request | Connection data.                                                                       |
| `ts`                                | Request | Timestamp.                                                                             |
| `request_type`, `path`              | Request | Request line.                                                                          |
| `headers`                           | Request | Raw request headers.                                                                   |
| `post_body`                         | Request | Body, present when there is one. `body_truncated: true` marks an oversized body.       |
| `iocs`                              | Engine  | When a command was extracted: download URLs, hosts and tools (e.g. `wget`, `busybox`). |

## Verdicts

- `EXPLOITATION` — a known exploit attempt; `command` holds what the attacker tried to run.
- `FINGERPRINTING` — probing of a known service or a bait file, not an exploit.
- `LOGIN` — a login attempt captured by a rule.
- `UNKNOWN` — no rule matched (the fallback rule).
- `DISCARD` — known noise: `/favicon.ico`, `/robots.txt`, `/.env` and similar.
- `ERROR` — a rule raised an exception while parsing the request.

Example record:

```json
{"veredict": "EXPLOITATION", "rule": "CVE_2023_25280", "command": ";id;", ...}
```
