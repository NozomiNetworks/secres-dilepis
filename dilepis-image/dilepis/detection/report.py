from enum import Enum


class Veredict(Enum):
    FINGERPRINTING = 1
    EXPLOITATION = 2
    LOGIN = 3
    UNKNOWN = 4


class Report:
    veredict: Veredict = None
    command = None
    user = None
    password = None
    response_code = 200
    response_text: bytes
    text = None
    port = None

    def get_dict(self) -> dict:
        ret_dict = self.__dict__
        ret_dict['veredict'] = self.veredict.name
        return ret_dict
