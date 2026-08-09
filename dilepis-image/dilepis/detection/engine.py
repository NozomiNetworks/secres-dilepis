import sys
import ntpath
import importlib
from glob import glob
from request import Request
from detection.report import Veredict


class Engine:

    rules: dict

    def __init__(self, port=None):
        self.load_rules(port)

    def load_rules(self, port=None) -> None:
        self.rules = dict()
        for rule_path in glob('detection/rules/*.py'):
            rule_name = ntpath.basename(rule_path)[:-3]
            if rule_name in ('__init__', 'rule'):
                continue
            module = importlib.import_module(f'detection.rules.{rule_name}')
            rule = getattr(module, rule_name.capitalize())()

            # port = None: First engine load. We want to load all rules
            # 'unknown' is always loaded
            if port is None or rule.port == port or rule_name == 'unknown':
                # print(f' - Loading rule {rule_name}')
                # 'Unknown' rule needs to know the port where it's listening to
                if rule_name == 'unknown' and port is not None:
                    rule.port = port
                self.rules[rule_name] = rule

    def scan(self, request: Request) -> list[dict]:
        detections = []
        unknown_repport = None
        for rule_name, rule in self.rules.items():
            try:
                report = rule.parse_request(request)
                if report and report.veredict:
                    full_report = dict()
                    full_report.update(report.get_dict())
                    full_report.update(request.get_dict())
                    full_report['rule'] = rule_name
                    if report.veredict == Veredict.EXPLOITATION:
                        full_report['exploit_ref'] = rule.exploit_ref
                    if rule_name != 'unknown':
                        detections.append(full_report)
                    else:
                        unknown_repport = full_report

            except Exception as why:
                # Diagnostics go to stderr: stdout is reserved for JSON records
                print(f'[!] @scan_request Unexpected exception in rule {rule_name}: {why}', file=sys.stderr)

        if len(detections) == 0:
            if unknown_repport is None:
                # The 'unknown' rule failed or was skipped: synthesize a report
                # so scan() never returns [None]
                unknown_repport = {'veredict': Veredict.ERROR.name, 'rule': 'unknown'}
                try:
                    unknown_repport.update(request.get_dict())
                except Exception as why:
                    print(f'[!] @scan_request Failed to build fallback report: {why}', file=sys.stderr)
            detections = [unknown_repport]

        return detections

    def list_ports_https(self) -> set[tuple[int, bool]]:

        ports_https = {(rule.port, rule.https) for rule in self.rules.values()}

        # Remove entry for 'Uknown' parser
        ports_https.remove((None, None))

        return ports_https
