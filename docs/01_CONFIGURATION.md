# Configuration

Dilepis is configured in `src/config.json`. There is nothing else to edit for a basic deployment.

```json
{
  "server_header": "Boa/0.94.14rc21",
  "max_connections": 256,
  "ports": {
    "80": {},
    "81": {},
    "443": {"tls": true},
    "8080": {},
    "8443": {"tls": true},
    "37215": {}
  },
  "tls": {
    "cert": "ssl/dlink_certificate.pem",
    "key": "ssl/dlink_key.pem"
  }
}
```

| Key               | What it does                                                                                     |
|-------------------|--------------------------------------------------------------------------------------------------|
| `ports`           | One entry per listening port. Empty options run plain HTTP; `{"tls": true}` runs HTTPS.          |
| `tls`             | Paths (relative to the `dilepis/` directory) of the certificate and key shared by all TLS ports. |
| `server_header`   | The `Server` header sent by default. Rules and bait can override it per response.                |
| `max_connections` | Cap on concurrent connections per port. Extra connections are dropped, not queued.               |

Every port runs a threaded server and every rule is checked on every port. Any port added to the config must also be published in `docker-compose.yml`:

```yaml
ports:
  - "80:80"
  - "443:443"
  # ...keep in sync with config.json
```

If the certificate or key cannot be loaded, TLS ports are skipped and the honeypot starts on the remaining ports. If no port can start, the process exits.

## Running

```sh
make up
```

Detections are appended to `/dilepis/logs/dilepis.json` (mounted as a volume in `docker-compose.yml`). One JSON line per detection. Startup and error messages go to stderr, so they show up in `docker logs` but never pollute the JSON file.

The container restarts the Python process automatically if it crashes.

## Running without Docker

For development, run it directly from `src`:

```sh
python3 dilepis.py
```

`python3 dilepis.py --list` prints each rule with its routes, bait files and keywords. It makes no network connections.
