from request import Request
from detection.report import Report


class Rule:

    title = "Title placeholder"
    exploit_ref = None  # Field with link to vuln when there is no vuln ID
    description = "Description placeholder"
    port = None
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:
        raise NotImplementedError
