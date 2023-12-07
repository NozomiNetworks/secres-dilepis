from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


class Basic_https(Rule):

    title = "Basic HTTPS"
    exploit_ref = None
    description = "Basic root request"
    port = 443
    https = True
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()

        if request.path != '/':
            return

        report.veredict = Veredict.FINGERPRINTING

        return report
