FROM ubuntu:14.04

RUN apt-get update && apt-get install -y \
    openssl \
    python \
    python-pip \
    netcat

WORKDIR /client

COPY . /client

CMD /bin/bash