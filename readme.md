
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
3. Add the next line to crontab
```
0 */2 * * * cp /home/ubuntu/honeypot/logs/dilepis.json /home/ubuntu/honeypot/logs/dilepis.json-$(date +"\%s") && > /home/ubuntu/honeypot/logs/dilepis.json
```