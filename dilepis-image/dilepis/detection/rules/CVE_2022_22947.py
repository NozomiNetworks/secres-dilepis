import re
import json
from request import Request
from detection.rules.rule import Rule
from detection.report import Report, Veredict


class Cve_2022_22947(Rule):

    title = "CVE-2022-22947"
    exploit_ref = "CVE-2022-22947"
    description = "CVE-2022-22947 remote command execution in Spring Cloud Gateway"
    port = 80
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:

        if request.request_type not in ('GET', 'POST', 'DELETE'):
            return

        report = Report()

        # Exploit
        if request.path.startswith('/actuator/gateway/routes'):
            if request.request_type == 'POST':
                report.veredict = Veredict.EXPLOITATION

                cmd_match = None

                try:
                    req_expl = json.loads(request.post_body)
                except (TypeError, ValueError, RecursionError):
                    req_expl = None

                filters = req_expl.get('filters') if isinstance(req_expl, dict) else None
                if not isinstance(filters, list):
                    filters = []

                for flt in filters:
                    if not isinstance(flt, dict):
                        continue
                    if flt.get('name', '') == 'AddResponseHeader':
                        args = flt.get('args', None)
                        exploit_str = args.get('value', None) if isinstance(args, dict) else None
                        if not isinstance(exploit_str, str):
                            continue
                        command_matches = re.findall(r'exec\((.*?)\)', exploit_str)
                        if command_matches:
                            cmd_match = command_matches[0]
                            report.command = cmd_match

                            report.response_code = 201
                            report.response_text = b''

                if cmd_match is None:
                    report.veredict = Veredict.ERROR

            elif request.request_type == 'GET':
                report.response_text = b'{"filters": ["\'Permission denied"]}'
                report.veredict = Veredict.DISCARD

            elif request.request_type == 'DELETE':
                report.veredict = Veredict.DISCARD

        elif request.path.startswith('/actuator/gateway/refresh'):
            report.veredict = Veredict.DISCARD

        else:
            return

        return report
