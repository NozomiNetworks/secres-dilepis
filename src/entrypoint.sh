#!/bin/bash

cd dilepis
while true
do
  printf "%s Starting dilepis honeypot\n" "$(date +'%Y-%m-%d %H:%M:%S')"
  python3 dilepis.py >> /dilepis/logs/dilepis.json
  sleep 1m
done
