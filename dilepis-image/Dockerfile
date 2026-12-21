FROM python:3.15-slim

RUN apt-get update && \
    apt-get -y upgrade && \
    apt-get install -y --no-install-recommends rsync openssh-client && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /dilepis
COPY . .
RUN mkdir -p logs

RUN chmod +x ./entrypoint.sh
ENTRYPOINT ["./entrypoint.sh"]
