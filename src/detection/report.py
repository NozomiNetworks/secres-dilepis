from enum import Enum


class Veredict(Enum):
    FINGERPRINTING = 1
    EXPLOITATION = 2
    LOGIN = 3
    UNKNOWN = 4
    DISCARD = 5
    ERROR = 6


class Report:
    veredict: Veredict = None
    command = None
    user = None
    password = None
    response_code: int = None
    response_text: bytes = None
    response_headers: dict = None
    error = None
    port = None

    def get_dict(self) -> dict:
        ret_dict = dict(self.__dict__)
        ret_dict['veredict'] = self.veredict.name

        if self.veredict == Veredict.EXPLOITATION and self.command is None:
            ret_dict['command'] = ''

        return ret_dict
