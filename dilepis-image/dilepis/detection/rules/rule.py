from request import Request
from detection.report import Report


class Rule:

    title = "Title placeholder"
    description = "Description placeholder"
    port = None
    https = False
    banner = None

    def parse_request(self, request: Request) -> Report:
        raise NotImplementedError
