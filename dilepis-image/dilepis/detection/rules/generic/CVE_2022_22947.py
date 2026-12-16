from detection.rules.rule import Rule, Route, Extract, Resp, Sample, Bait, ANY, DISCARD, ERROR

ROUTES_PREFIX = '/actuator/gateway/routes'
GET_RESPONSE = b'{"filters": ["\'Permission denied"]}'

SAMPLE_BODY = (
    '{"id":"hacktest","filters":[{"name":"AddResponseHeader","args":{"name":"Result","value":'
    '"#{new String(T(org.springframework.util.StreamUtils).copyToByteArray(T(java.lang.Runtime)'
    '.getRuntime().exec(new String[]{\\"id\\"}).getInputStream()))}"}}],"uri":"http://example.com"}'
)


class Cve_2022_22947(Rule):

    cve = "CVE-2022-22947"
    description = "Spring Cloud Gateway SpEL injection remote command execution"
    tags = ('kev', 'generic', 'rce')
    routes = (
        Route('POST', prefix=ROUTES_PREFIX,
              extract=(Extract('json', r'exec\((.*?)\)\.getInputStream'), Extract('json', r'exec\((.*?)\)')),
              no_command=ERROR,
              response=Resp(201, b'Created')),
        Route('GET', prefix=ROUTES_PREFIX, verdict=DISCARD,
              response=Resp(body=GET_RESPONSE, headers={'Content-Type': 'application/json'})),
        Route('DELETE', prefix=ROUTES_PREFIX, verdict=DISCARD),
        Route(ANY, prefix='/actuator/gateway/refresh', verdict=DISCARD),
    )
    bait = (Bait('/actuator', 'spring/actuator.json', content_type='application/vnd.spring-boot.actuator.v3+json'),)
    keywords = ('Spring Cloud Gateway', 'Whitelabel Error Page')
    samples = (
        Sample('POST', '/actuator/gateway/routes/hacktest', body=SAMPLE_BODY,
               command='new String[]{"id"}'),
        Sample('POST', '/actuator/gateway/routes/hacktest', body='not json', expect=ERROR),
        Sample('GET', '/actuator/gateway/routes/hacktest', expect=DISCARD),
        Sample('POST', '/actuator/gateway/refresh', expect=DISCARD),
    )
