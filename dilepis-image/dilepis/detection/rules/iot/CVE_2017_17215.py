import re
from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


class Cve_2017_17215(Rule):

    title = "CVE-2017-17215"
    exploit_ref = "CVE-2017-17215"
    description = "Huawey HG532 Series Router Remote Command Execution - CVE-2017-17215"
    port = 37215
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()
        if request.request_type != 'POST':
            return

        if '/ctrlt/DeviceUpgrade_1' not in request.path:
            return

        patt = r'<NewStatusURL>\$\((.*)\)</NewStatusURL>'
        command = re.findall(patt, request.post_body)
        if command:
            report.command = command[0]

        report.veredict = Veredict.EXPLOITATION

        return report
