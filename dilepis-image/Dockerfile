FROM ubuntu:22.04

# Only the interpreter is needed: rsync/openssh-client were unused and are
# exactly the pivot/exfiltration tools an attacker would want on a box that
# parses 100% hostile traffic
RUN apt-get update && \
    apt-get -y upgrade && \
    apt-get install -y --no-install-recommends python3 && \
    rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 10001 --shell /usr/sbin/nologin dilepis

WORKDIR /dilepis
COPY . .

RUN chmod +x ./entrypoint.sh && \
    mkdir -p /dilepis/logs && \
    chown dilepis /dilepis/logs

USER dilepis
ENTRYPOINT ["./entrypoint.sh"]
