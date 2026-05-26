FROM ubuntu:14.04

RUN apt-get update && apt-get install -y \
    build-essential \
    wget \
    python \
    net-tools

WORKDIR /tmp

RUN wget --no-check-certificate \
https://github.com/openssl/openssl/archive/refs/tags/OpenSSL_1_0_1f.tar.gz \
-O openssl-1.0.1f.tar.gz

RUN tar -xzf openssl-1.0.1f.tar.gz

RUN ls -la /tmp
RUN find /tmp -maxdepth 3 -name config -type f

WORKDIR /tmp/openssl-OpenSSL_1_0_1f

RUN ./config
RUN make
RUN make install_sw

RUN openssl version

RUN openssl req -x509 -nodes -days 365 \
    -newkey rsa:2048 \
    -keyout key.pem \
    -out cert.pem \
    -subj "/CN=localhost"

EXPOSE 4433

CMD /usr/local/ssl/bin/openssl s_server \
    -accept 4433 \
    -cert /tmp/openssl-OpenSSL_1_0_1f/cert.pem \
    -key /tmp/openssl-OpenSSL_1_0_1f/key.pem \
    -www 