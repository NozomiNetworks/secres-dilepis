import re
import secrets
from request import Request
from urllib.parse import unquote
from detection.rules.rule import Rule
from detection.report import Report, Veredict


EXPLOIT_OK_RESPONSE = b"<meta http-equiv=refresh content='2; url=/my_certificate.htm'>"


class Cve_2019_1652(Rule):

    title = "CVE-2019-1652"
    exploit_ref = "CVE-2019-1652"
    description = "CVE-2019-1652 Cisco RV320 and RV325 Unauthenticated Remote Code Execution"
    port = 80
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        if request.request_type != 'POST':
            return

        report = Report()
        # Set-Cookie
        if request.path == '/cgi-bin/userLogin.cgi':
            report.veredict = Veredict.LOGIN
            # TODO : Which credentials?????

            report.user = ''
            report.password = ''

            report.response_headers = {'Set-Cookie': secrets.token_hex(16)}

        # Exploit
        elif re.match(r'/certificate_handle2?\.htm\?type=\d', request.path):
            report.veredict = Veredict.EXPLOITATION
            report.response_text = EXPLOIT_OK_RESPONSE

            common_name_matches = re.findall(r'common_name=(.*?)(?:&|$)', unquote(request.post_body))
            if common_name_matches:
                common_name = common_name_matches[0]
                cmd_matches = re.findall(r'\'\$\((.*?)\)\'', common_name)
                if cmd_matches:
                    report.command = cmd_matches[0]

        else:
            return

        return report
