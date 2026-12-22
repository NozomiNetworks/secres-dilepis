"""Pull payload hosts and download tools out of an extracted command."""
import re
import ipaddress

_URL_RE = re.compile(r'\b(?:https?|ftp|tftp)://[^\s\'"`;|&<>()]+', re.I)
_IP_RE = re.compile(r'(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(?![\d.])')
_TOOL_RE = re.compile(r'(?<![\w/.-])(?:/[\w/.-]*/)?'
                      r'(wget|curl|tftp|ftpget|busybox|nc|ncat|python3?|perl|powershell|certutil)\b', re.I)


def extract_iocs(command: str) -> dict:
    iocs = {}

    urls = list(dict.fromkeys(_URL_RE.findall(command)))
    if urls:
        iocs['urls'] = urls

    hosts = []
    for ip, port in _IP_RE.findall(command):
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        hosts.append(f'{ip}:{port}' if port else ip)
    if hosts:
        iocs['hosts'] = list(dict.fromkeys(hosts))

    tools = [tool.lower() for tool in _TOOL_RE.findall(command)]
    if tools:
        iocs['tools'] = list(dict.fromkeys(tools))

    return iocs
