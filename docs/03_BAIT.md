# Bait

Bait attracts scanners and search-engine dorks. It is always declared on the rule it belongs to, so every bait file and keyword has an owner:

```python
class Cve_2023_25280(Rule):
    ...
    bait = (Bait('/HNAP1/', 'dlink/hnap1.xml', content_type='text/xml'),)
    keywords = ('D-LINK', 'DIR-820L')
```

## Bait files

`Bait(path, file, code=200, content_type=None, headers=None)` serves `dilepis-image/dilepis/bait/<file>` on GET/HEAD `path`. The hit is logged as `FINGERPRINTING` under the owning rule.

- Bait routes are checked after the rule's own routes, so an exploit route on the same path wins.
- A `Server` entry in `headers` replaces the global `Server` header for that response.
- `content_type` defaults to the guessed MIME type of the file, falling back to `text/html`.

## Keywords

`keywords` are hidden in the composite page (`bait/index.html`, inserted at the `<!--KEYWORDS-->` marker), which is the default answer for every request no rule answers. Devices visible on search engines attract targeted scanner traffic.

## Guarantees enforced by the tests

The tests fail if:

- a file in `bait/` is not owned by any rule,
- two rules serve bait on the same path,
- a rule name or CVE id appears in the composite page (the bait must not reveal that it is a honeypot).

`python3 dilepis.py --list` prints each rule with its bait files and keywords.
