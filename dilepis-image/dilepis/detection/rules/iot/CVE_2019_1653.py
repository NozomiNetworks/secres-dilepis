from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


CONFIG_RESPONSE = b'USERNAME=root\nPASSWD=adminadmin123\n'


class Cve_2019_1653(Rule):

    title = "CVE-2019-1653"
    exploit_ref = "CVE-2019-1653"
    description = "CVE-2019-1653 Cisco RV320 and RV325 information disclosure"
    port = 80
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()
        if request.path != '/cgi-bin/config.exp' or request.request_type != 'GET':
            return

        report.veredict = Veredict.EXPLOITATION
        report.response_text = CONFIG_RESPONSE

        return report
