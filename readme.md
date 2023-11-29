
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