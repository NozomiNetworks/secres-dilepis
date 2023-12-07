from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


class Basic_http(Rule):

    title = "Basic HTTP"
    exploit_ref = None
    description = "Basic root request"
    port = 80
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()

        if request.path != '/':
            return

        report.veredict = Veredict.FINGERPRINTING

        return report
