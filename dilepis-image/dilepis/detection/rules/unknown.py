from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict

DISCARDED_PATHS = [
    '/favicon.ico', '/robots.txt', '.well-known/security.txt', 'sitemap.xml', '.env'
]


class Unknown(Rule):

    title = "Unknown HTTP/S request"
    exploit_ref = None
    description = "Unknown request, maybe an un supported exploit"
    port = None
    https = None
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()

        if request.path in DISCARDED_PATHS:
            report.veredict = Veredict.DISCARD
        else:
            report.veredict = Veredict.UNKNOWN

        report.port = self.port

        return report
