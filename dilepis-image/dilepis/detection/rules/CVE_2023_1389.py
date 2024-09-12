import re
from request import Request
from urllib.parse import unquote
from detection.rules.rule import Rule
from detection.report import Report, Veredict


class Cve_2023_1389(Rule):

    title = "CVE-2023-1389"
    exploit_ref = "CVE-2023-1389"
    description = "CVE-2023-1389 remote command execution in TP-Link Archer devices"
    port = 80
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        report = Report()
        if request.request_type != 'GET':
            return

        # Exploit
        if not request.path.startswith('/cgi-bin/luci/;stok=/locale'):
            return

        report.veredict = Veredict.EXPLOITATION
        report.command = request.path  # Just in case regexp fails

        command_matches = re.findall(r'country=\$\((.*?)\)', request.path)
        if command_matches:
            cmd_match = command_matches[0]
            report.command = unquote(cmd_match)
        else:
            command_matches_2 = re.findall(r'country=([^&]*)', request.path)
            if command_matches_2:
                cmd_match = command_matches_2[0]
                report.command = unquote(cmd_match)

        return report
