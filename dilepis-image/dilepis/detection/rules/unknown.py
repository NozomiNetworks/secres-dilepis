from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict

DISCARDED_PATHS = [
    '/favicon.ico', '/robots.txt', '/.well-known/security.txt', '/sitemap.xml', '/.env'
]


class Unknown(Rule):
    """Fallback used by the engine when no other rule matched. Not part of the normal rule list."""

    title = "Unknown HTTP/S request"
    description = "Unknown request, maybe an unsupported exploit"

    def parse_request(self, request: Request) -> Report:
        report = Report()
        report.veredict = Veredict.DISCARD if request.path_only in DISCARDED_PATHS else Veredict.UNKNOWN
        report.port = request.dst_port
        return report
