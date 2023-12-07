import re
from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


class Cve_2021_45382(Rule):

    title = "CVE-2021-45382"
    exploit_ref = "CVE-2021-45382"
    description = "CVE-2021-45382 remote command execution in DLINK devices"
    port = 80
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()
        if request.request_type != 'POST':
            return

        # Exploit
        if request.path == '/ddns_check.ccp':
            report.veredict = Veredict.EXPLOITATION

            command_matches = re.findall(r'ddnsHostName=(.*?)(?:&|$)', request.post_body)
            # TODO: Get also ddnsUsername= , but they use to be the same
            if command_matches:
                cmd_match = command_matches[0]
                report.command = cmd_match

        return report
