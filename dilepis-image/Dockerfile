FROM ubuntu:22.04

RUN apt-get update && \
    apt-get -y upgrade && \
    apt-get install -y python3-pip rsync openssh-client
WORKDIR /dilepis
COPY . .
#RUN pip3 install -r ./dilepis/requirements.txt

RUN chmod +x ./entrypoint.sh
ENTRYPOINT ["./entrypoint.sh"]