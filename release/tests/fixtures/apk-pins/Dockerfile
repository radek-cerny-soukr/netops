FROM python:3.15.3-alpine3.24@sha256:6947c3eacf26112c4cfe9197abade4e09c985bf27213f8be46a86e0c7a51a71e AS base
# A comment that mentions apk add is not a pin.
RUN true \
    && apk add --no-cache --no-logfile --upgrade \
        busybox~1.37.0 "sqlite-libs~3.54.1" \
        openssh-keygen~10.3_p1
FROM base AS builder
RUN apk add --no-cache --upgrade gcc~15.2.0 musl-dev=1.2.6-r3
