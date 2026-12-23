# Dilepis

Dilepis is an HTTP honeypot for IoT, OT and edge devices. It detects known exploit attempts and extracts the command the attacker tried to run, so you learn not only that you were scanned but what the payload would have done on the device.

It works both ways:

- **Detection.** A declarative rule engine matches requests against known exploits (CVEs), extracts the injected command from the request, and enriches it with IOCs such as download URLs and tools. Every detection is a JSON line, ready to be shipped anywhere.
- **Deception.** For known fingerprinting requests it answers like the vulnerable device would: it imitates D-Link devices, Spring Boot Actuator and similar services, serves fake device pages, and hides keywords in its default page so search-engine dorks find it and scanners come back for more.

Rules cover CVEs across routers, cameras, OT gear and edge appliances, and adding a new one is a few lines of Python (see [Writing rules](docs/02_WRITING_RULES.md)).

Based on [Alexey Kleymenov's Super Simple HTTP Honeypot](https://github.com/alexey-kleymenov/reverse_engineering_tools/tree/master/honeypots/super_simple_http_honeypot).

# Getting started

```sh
make up
```

That's it. The honeypot listens on the ports defined in `src/config.json` (80, 81, 443/TLS, 8080, 8443/TLS, 37215 by default) and appends every detection to `/dilepis/logs/dilepis.json`, one JSON line per event:

```json
{"veredict": "EXPLOITATION", "rule": "CVE_2023_25280", "command": ";id;", ...}
```

Follow the detections live with `make logs`, stop the stack with `make down`.

# Development

`make install` once, then `make check` runs what CI runs: ruff, mypy and the tests. To iterate quickly, run the honeypot directly: `python3 dilepis.py` from `src`. You need Python ≥3.14 and [poetry](https://python-poetry.org).

# Documentation

| Document                                  | Covers                                                                        |
|-------------------------------------------|-------------------------------------------------------------------------------|
| [Configuration](docs/01_CONFIGURATION.md) | Ports, TLS, the `Server` header, log output, running with and without Docker. |
| [Writing rules](docs/02_WRITING_RULES.md) | The rule format: routes, extracts, verdicts and custom overrides.             |
| [Bait](docs/03_BAIT.md)                   | Fingerprint pages and search-engine keywords that attract scanners.           |
| [Logs](docs/04_LOGS.md)                   | Record fields, verdicts and IOCs.                                             |
| [Tests](docs/05_TESTS.md)                 | Running the test suite and the guarantees it enforces.                        |

# License

Released under the [BSD 3-Clause License](LICENSE).
