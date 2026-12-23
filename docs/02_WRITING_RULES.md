# Writing rules

Rules live in `src/detection/rules/<generic|iot|ot|edge>/`, one file per rule. They are discovered automatically at startup: every `Rule` subclass in the package is loaded and instantiated.

A rule lists `routes`. The first route that matches the request decides the verdict, what to extract and what to answer.

```python
from detection.rules.rule import Rule, Route, Extract, Resp, Sample

class Cve_2023_25280(Rule):
    cve = 'CVE-2023-25280'
    description = 'D-Link DIR-820 ping.ccp command injection'
    tags = ('kev', 'iot', 'rce')
    routes = (Route('POST', path='/ping.ccp', extract=Extract('form', 'ping_addr')),)
    samples = (Sample('POST', '/ping.ccp', body='ping_addr=%3Bid%3B', command=';id;'),)
```

## Rule attributes

| Attribute          | Purpose                                                                                                                 |
|--------------------|-------------------------------------------------------------------------------------------------------------------------|
| `cve`              | `'CVE-...'` or a tuple of them.                                                                                         |
| `title`            | Short title for the log record. Defaults to the CVE id(s).                                                              |
| `description`      | What the rule detects.                                                                                                  |
| `exploit_ref`      | Reference written to the log for `EXPLOITATION` verdicts. Defaults to the CVE id(s); set it for exploits without a CVE. |
| `tags`             | Copied into every record, e.g. `('kev', 'iot', 'rce')`.                                                                 |
| `ports`            | Optional port filter, e.g. `ports=(80, 8080)`. By default a rule sees every port.                                       |
| `routes`           | Matchers, checked in order.                                                                                             |
| `samples`          | Real-world requests replayed by the tests. At least one is required.                                                    |
| `bait`, `keywords` | See [03_BAIT.md](03_BAIT.md).                                                                                           |

`name` (used as `rule` in the logs) defaults to the module file name.

## Route

`Route` combines request matchers with the report to build and the answer to send. All given matchers must hold.

| Matcher    | Matches                                   |
|------------|-------------------------------------------|
| `path`     | Exact path, without query string.         |
| `prefix`   | Raw path (with query) starts with this.   |
| `regex`    | `re.search` on the raw path (with query). |
| `contains` | Substring of the URL-decoded path.        |
| `when`     | Any predicate, `lambda request: bool`.    |

Optional fields:

- `verdict`: one of `EXPLOITATION` (default), `FINGERPRINTING`, `LOGIN`, `DISCARD`, `ERROR`.
- `extract`, `user`, `password`: one `Extract` or a tuple, tried in order, first non-empty wins.
- `no_command`: verdict to use when `extract` finds nothing.
- `response=Resp(code, body, headers)`: canned answer. `body=None` keeps the default page; `b''` sends an empty body.

## Extract

`Extract(source, key, regex=..., decode=...)` pulls a value (usually the injected command) out of the request.

- `form` / `query` / `cookie`: `key` is the field name. An optional `regex` narrows the value; the whole value is used when it does not match.
- `path`, `unquoted_path`, `body`, `json`, `any`, `header:<Name>`: `key` is a regex; the first group wins, and `key=None` takes the whole text. `json` searches every string value of a JSON body. `any` checks the unquoted path, the raw headers and the body.
- `decode`: `url` or `base64`, applied to the extracted value.

## Overrides

When a regex is not enough, a rule can override:

- `extract_command(request, route)` — custom command extraction.
- `build_report(request, route)` — full control over the report.
- `parse_request(request)` — full control over matching; return a `Report` or `None`.

## What the engine adds

The engine adds `tags` to each record and, when a command was extracted, `iocs` (download URLs, hosts and tools such as `wget` or `busybox`). If a rule raises an exception, the request still goes to the other rules and the failing one is logged with verdict `ERROR`. When no rule matches, a fallback rule logs the request as `UNKNOWN` (or `DISCARD` for common noise like `/favicon.ico`).
