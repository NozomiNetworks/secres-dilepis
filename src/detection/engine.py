import pkgutil
import importlib

import detection.rules as rules_package
from request import Request
from detection.iocs import extract_iocs
from detection.report import Report, Veredict
from detection.rules.rule import Rule
from detection.rules.unknown import Unknown


def load_rules() -> list[Rule]:
    """Import every module under detection/rules (subfolders included) and instantiate each Rule subclass."""
    for module in pkgutil.walk_packages(rules_package.__path__, rules_package.__name__ + '.'):
        importlib.import_module(module.name)

    classes, pending = [], list(Rule.__subclasses__())
    while pending:
        cls = pending.pop()
        pending.extend(cls.__subclasses__())
        # Only rules shipped in the package (not helpers defined elsewhere, e.g. in tests)
        if cls is not Unknown and cls.__module__.startswith(rules_package.__name__ + '.'):
            classes.append(cls)

    return [cls() for cls in sorted(classes, key=lambda c: c.name)]


class Engine:

    def __init__(self, rules: list[Rule] | None = None):
        self.rules = load_rules() if rules is None else rules
        self.fallback = Unknown()

    def scan(self, request: Request) -> list[dict]:
        detections = []
        for rule in self.rules:
            if rule.ports and request.dst_port not in rule.ports:
                continue
            try:
                report = rule.parse_request(request)
            except Exception as why:  # A broken rule must not hide the request from the other rules
                report = Report()
                report.veredict = Veredict.ERROR
                report.error = f'{type(why).__name__}: {why}'

            if report and report.veredict:
                detections.append(self._full_report(rule, report, request))

        if not detections:
            detections.append(self._full_report(self.fallback, self.fallback.parse_request(request), request))

        return detections

    @staticmethod
    def _full_report(rule: Rule, report: Report, request: Request) -> dict:
        full_report = report.get_dict()
        full_report.update(request.get_dict())
        full_report['rule'] = rule.name
        if rule.tags:
            full_report['tags'] = list(rule.tags)
        if report.veredict == Veredict.EXPLOITATION:
            full_report['exploit_ref'] = rule.exploit_ref
        if report.command:
            iocs = extract_iocs(report.command)
            if iocs:
                full_report['iocs'] = iocs
        return full_report
