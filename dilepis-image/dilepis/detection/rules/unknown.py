from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


class Unknown(Rule):

    title = "Unknown HTTP/S request"
    description = "Unknown request, maybe an un supported exploit"
    port = None
    https = None
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()

        if request.path in ('/favicon.ico', '/robots.txt'):
            report.veredict = Veredict.DISCARD
        else:
            report.veredict = Veredict.UNKNOWN

        report.port = self.port

        return report
