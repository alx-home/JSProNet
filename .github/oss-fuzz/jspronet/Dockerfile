FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04

LABEL maintainer="Alexandre GARCIN <alexgarcin69@gmail.com>"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ninja-build \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth 1 https://github.com/alx-home/JSProNet.git jspronet

WORKDIR $SRC/jspronet
COPY build.sh $SRC/