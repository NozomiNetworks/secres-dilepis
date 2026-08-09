
# Dilepis

HTTP honeypot aimed to detect known exploits and extract the executed command. It also detects known fingerprinting requests related to known exploits and responds to mimic a vulnerable server.

Based on [Alexey Kleymenov's Super Simple HTTP Honeypot](https://github.com/alexey-kleymenov/reverse_engineering_tools/tree/master/honeypots/super_simple_http_honeypot).

# How to run

1. Run the following command to build the container
```
docker-compose build --no-cache
```
2. Run the following command to run the container
```
docker-compose up -d
```
3. Add the next lines to crontab. Rotation is done with an atomic `mv` followed by a container restart: the honeypot keeps the log open in append mode, so any record written after the rename still lands in the archived file until the restart reopens a fresh `dilepis.json` — no detection record is ever lost. Note the restart briefly interrupts listening (a few seconds every 2 hours). The second line prunes archives older than 30 days.
```
0 */2 * * * mv /home/ubuntu/honeypot/logs/dilepis.json /home/ubuntu/honeypot/logs/dilepis.json-$(date +"\%s") && docker restart dilepis
30 0 * * * find /home/ubuntu/honeypot/logs -name 'dilepis.json-*' -mtime +30 -delete
```