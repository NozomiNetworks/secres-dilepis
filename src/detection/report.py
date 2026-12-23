from enum import Enum


class Veredict(Enum):
    FINGERPRINTING = 1
    EXPLOITATION = 2
    LOGIN = 3
    UNKNOWN = 4
    DISCARD = 5
    ERROR = 6


class Report:
    veredict: Veredict | None = None
    command: str | None = None
    user: str | None = None
    password: str | None = None
    response_code: int | None = None
    response_text: bytes | None = None
    response_headers: dict | None = None
    error: str | None = None
    port: int | None = None

    def get_dict(self) -> dict:
        ret_dict = dict(self.__dict__)
        ret_dict['veredict'] = self.veredict.name if self.veredict else None

        if self.veredict == Veredict.EXPLOITATION and self.command is None:
            ret_dict['command'] = ''

        return ret_dict
