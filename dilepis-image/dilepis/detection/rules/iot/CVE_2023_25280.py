import re
from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


class Cve_2023_25280(Rule):

    title = "CVE-2023-25280"
    exploit_ref = "CVE-2023-25280"
    description = "CVE-2023-25280 remote command execution in DLINK devices"
    port = 80
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()
        if request.request_type != 'POST':
            return

        # Exploit
        if request.path != '/ping.ccp':
            return

        report.veredict = Veredict.EXPLOITATION

        command_matches = re.findall(r'ping_addr=(.*?)(?:&|$)', request.post_body)
        if command_matches:
            cmd_match = command_matches[0]
            report.command = cmd_match

        return report
