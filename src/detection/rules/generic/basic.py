from detection.rules.rule import Rule, Route, Sample, ANY, FINGERPRINTING


class Basic(Rule):

    title = "Basic root request"
    description = "Request to / on any port (scanners, crawlers, fingerprinting)"
    tags = ('generic',)
    routes = (Route(ANY, path='/', verdict=FINGERPRINTING),)
    samples = (
        Sample('GET', '/', expect=FINGERPRINTING),
        Sample('HEAD', '/', port=443, expect=FINGERPRINTING),
    )
