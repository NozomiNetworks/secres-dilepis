from detection.rules.rule import Rule, Route, Resp, Sample

CONFIG_RESPONSE = b'USERNAME=root\nPASSWD=adminadmin123\n'


class Cve_2019_1653(Rule):

    cve = "CVE-2019-1653"
    description = "Cisco RV320 and RV325 information disclosure"
    tags = ('kev', 'iot', 'info')
    routes = (Route('GET', path='/cgi-bin/config.exp', response=Resp(body=CONFIG_RESPONSE)),)
    samples = (Sample('GET', '/cgi-bin/config.exp', command=''),)
