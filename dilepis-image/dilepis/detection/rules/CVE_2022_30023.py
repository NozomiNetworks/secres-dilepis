import re
from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


LOGIN_RESPONSE = b'<html>BroadBand Device Webserver</html>'
CMD_RESPONSE = b'<html>BroadBand Device Webserver<body><pre>command not found<form>'\
               b'<input type=button value=null></body></html>'


class Cve_2022_30023(Rule):

    title = "CVE-2022-30023"
    exploit_ref = "CVE-2022-30023"
    description = "CVE-2022-30023 remote command execution in Tenda HG9 devices"
    port = 80
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        if request.request_type != 'POST':
            return

        report = Report()

        # Login + Fingerprinting
        if request.path == '/boaform/admin/formLogin':
            report.veredict = Veredict.LOGIN

            user_matches = re.findall(r'username=(.*?)(?:&|$)', request.post_body)
            if user_matches:
                report.user = user_matches[0]

            # Tenda HG9 login POSTs carry the password in the 'psd' parameter
            password_matches = re.findall(r'psd=(.*?)(?:&|$)', request.post_body)
            if password_matches:
                report.password = password_matches[0]

            report.response_text = LOGIN_RESPONSE

        # Exploit
        elif request.path == '/boaform/formPing':
            report.veredict = Veredict.EXPLOITATION

            command_matches = re.findall(r'pingAddr=(.*?)(?:&|$)', request.post_body)
            if command_matches:
                cmd_match = command_matches[0]
                if cmd_match.startswith('%3B'):
                    cmd_match = cmd_match[3:]
                report.command = cmd_match

            report.response_text = CMD_RESPONSE

        else:
            return

        return report
