
# Dilepis

HTTP honeypot aimed to detect known exploits and extract the executed command. It also detects known fingerprinting requests related to known exploits and responds to mimic a vulnerable server.

Based on [Alexey Kleymenov's Super Simple HTTP Honeypot](https://github.com/alexey-kleymenov/reverse_engineering_tools/tree/master/honeypots/super_simple_http_honeypot).

# How to run

1. Run the following command to build the container
```
docker-compose build --no-cache
```
2. Run the following command to run the container
```
docker-compose up -d
```
3. Add the next line to crontab
```
0 */2 * * * cp /home/ubuntu/honeypot/logs/dilepis.json /home/ubuntu/honeypot/logs/dilepis.json-$(date +"\%s") && > /home/ubuntu/honeypot/logs/dilepis.json
```

# Configuration

`dilepis-image/dilepis/config.json` sets the listening ports, which of them use TLS, the certificate, the `Server` header and the maximum number of concurrent connections. Every port runs a threaded server and every rule is checked on every port. Any port added there must also be published in `docker-compose.yml`.

Detections are written to stdout as JSON lines (one per detection). Startup and error messages go to stderr.

# Writing rules

Rules live in `dilepis-image/dilepis/detection/rules/<generic|iot|ot|edge>/`, one file per rule. They are discovered automatically. A rule lists `routes`: the first route that matches the request decides the verdict, what to extract and what to answer.

```python
from detection.rules.rule import Rule, Route, Extract, Resp, Sample

class Cve_2023_25280(Rule):
    cve = 'CVE-2023-25280'
    description = 'D-Link DIR-820 ping.ccp command injection'
    tags = ('kev', 'iot', 'rce')
    routes = (Route('POST', path='/ping.ccp', extract=Extract('form', 'ping_addr')),)
    samples = (Sample('POST', '/ping.ccp', body='ping_addr=%3Bid%3B', command=';id;'),)
```

- `Route` matchers: `path` (exact, without query), `prefix` and `regex` (raw path with query), `contains` (URL-decoded path), `when` (any predicate). Optional `verdict`, `extract`, `user`/`password`, `no_command` and `response=Resp(code, body, headers)`.
- `Extract(source, key, regex=..., decode=...)`: `form`/`query`/`cookie` take a field name; `path`, `unquoted_path`, `body`, `json`, `any` and `header:<Name>` take a regex. `decode` is `url` or `base64`. A tuple of extracts is tried in order.
- When a regex isn't enough, override `extract_command()`, `build_report()` or `parse_request()`.
- Every rule needs at least one `Sample`. The tests replay each one through the whole engine and check that only that rule fires, with the expected verdict and command.

The engine adds `tags` and, when a command was extracted, `iocs` (download URLs, hosts and tools such as `wget` or `busybox`) to each record.

# Bait

Bait attracts scanners and search-engine dorks. It is always declared on the rule it belongs to, so every bait file and keyword has an owner:

```python
class Cve_2023_25280(Rule):
    ...
    bait = (Bait('/HNAP1/', 'dlink/hnap1.xml', content_type='text/xml'),)
    keywords = ('D-LINK', 'DIR-820L')
```

- `Bait(path, file, code=200, content_type=None, headers=None)` serves `dilepis-image/dilepis/bait/<file>` on GET/HEAD `path`. The hit is logged as `FINGERPRINTING` under the owning rule. Bait routes are checked after the rule's own routes. A `Server` entry in `headers` replaces the global `Server` header for that response.
- `keywords` are hidden in the composite page (`bait/index.html`, at `<!--KEYWORDS-->`), which is the default answer for every request no rule answers.
- `python3 dilepis.py --list` prints each rule with its routes, bait files and keywords.
- The tests fail if a file in `bait/` is not owned by any rule, if two rules serve bait on the same path, or if a rule name or CVE id appears in the composite page.

# Tests

```
cd dilepis-image/dilepis
python3 -m unittest discover -s tests
```
