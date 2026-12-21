# Tests

```sh
cd dilepis-image/dilepis
python3 -m unittest discover -s tests
```

## What the tests enforce

- **Samples.** Every rule needs at least one `Sample`. The tests replay each one through the whole engine and check that only that rule fires, with the expected verdict and command. This catches collisions between rules and broken regexes.
- **Bait ownership.** Every file in `bait/` must be owned by a rule, and two rules must not serve bait on the same path.
- **No honeypot leaks.** A rule name or CVE id must not appear in the composite page (`bait/index.html`); the bait must not reveal that it is a honeypot.

Add a `Sample` for every new route. A sample that fires two rules fails the tests, which is the main guard when writing rules that share paths with existing ones.
