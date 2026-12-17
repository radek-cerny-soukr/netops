FROM python:3.15.3-alpine3.24@sha256:6947c3eacf26112c4cfe9197abade4e09c985bf27213f8be46a86e0c7a51a71e AS base
LABEL org.opencontainers.image.title="netops" \
      org.opencontainers.image.version="1.0.24" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    NETOPS_ASKPASS_PROGRAM=/usr/local/bin/netops-askpass
RUN --mount=type=secret,id=extra_ca,required=false --mount=type=tmpfs,target=/run/netops-ca \
    if [ -s /run/secrets/extra_ca ]; then cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /run/netops-ca/ca.pem && export PIP_CERT=/run/netops-ca/ca.pem SSL_CERT_FILE=/run/netops-ca/ca.pem; fi \
    && case "$(apk --print-arch)" in \
        x86_64) busybox_version=1.37.0-r35; sqlite_version=3.54.1-r1 ;; \
        aarch64) busybox_version=1.37.0-r32; sqlite_version=3.54.1-r0 ;; \
        *) echo "No BusyBox/SQLite pin for this architecture" >&2; exit 1 ;; \
    esac \
    && apk add --no-cache --no-logfile \
        apk-tools=3.0.12-r0 libapk=3.0.12-r0 \
        "busybox=$busybox_version" "busybox-binsh=$busybox_version" "ssl_client=$busybox_version" \
        "sqlite-libs=$sqlite_version" \
        libedit=20260508.3.1-r1 libffi=3.8.3-r0 \
        openssh-client-common=10.3_p1-r2 openssh-client-default=10.3_p1-r2 openssh-keygen=10.3_p1-r2
RUN addgroup -g 51000 -S netops-gateway \
    && adduser -u 51000 -S -D -H -G netops-gateway netops-gateway \
    && addgroup -g 51001 -S netops-helper \
    && adduser -u 51001 -S -D -H -G netops-helper netops-helper \
    && addgroup -g 51002 -S netops-auditor \
    && adduser -u 51002 -S -D -H -G netops-auditor netops-auditor \
    && addgroup -g 51003 -S netops-admin \
    && adduser -u 51003 -S -D -H -G netops-admin netops-admin
WORKDIR /app
COPY requirements.lock /app/requirements.lock
RUN --mount=type=secret,id=extra_ca,required=false --mount=type=tmpfs,target=/run/netops-ca \
    if [ -s /run/secrets/extra_ca ]; then cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /run/netops-ca/ca.pem && export PIP_CERT=/run/netops-ca/ca.pem SSL_CERT_FILE=/run/netops-ca/ca.pem; fi \
    && umask 022 && python -m pip install --root-user-action=ignore --no-cache-dir --only-binary=:all: --require-hashes -r /app/requirements.lock && python -m pip check

FROM base AS builder
ARG SOURCE_DATE_EPOCH
RUN --mount=type=secret,id=extra_ca,required=false --mount=type=tmpfs,target=/run/netops-ca \
    if [ -s /run/secrets/extra_ca ]; then cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /run/netops-ca/ca.pem && export PIP_CERT=/run/netops-ca/ca.pem SSL_CERT_FILE=/run/netops-ca/ca.pem; fi \
    && apk add --no-cache --no-logfile \
        binutils=2.45.1-r1 gcc=15.2.0-r5 gmp=6.3.0-r4 isl26=0.26-r2 jansson=2.15.0-r0 \
        libatomic=15.2.0-r5 libgcc-static=15.2.0-r5 libgomp=15.2.0-r5 \
        mpc1=1.3.1-r1 mpfr4=4.2.2-r0 musl-dev=1.2.6-r3
WORKDIR /build
COPY build-requirements.lock /build/build-requirements.lock
RUN --mount=type=secret,id=extra_ca,required=false --mount=type=tmpfs,target=/run/netops-ca \
    if [ -s /run/secrets/extra_ca ]; then cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /run/netops-ca/ca.pem && export PIP_CERT=/run/netops-ca/ca.pem SSL_CERT_FILE=/run/netops-ca/ca.pem; fi \
    && python -m pip install --root-user-action=ignore --no-cache-dir --no-deps --only-binary=:all: --require-hashes -r /build/build-requirements.lock && python -m pip check
COPY pyproject.toml LICENSE /build/
COPY src/netops /build/src/netops
COPY components/netops-core/src/netops_core /build/components/netops-core/src/netops_core
COPY components/netops-helper/src/netops_helper /build/components/netops-helper/src/netops_helper
COPY components/netops-auditor/src/netops_auditor /build/components/netops-auditor/src/netops_auditor
COPY components/netops-admin/src/netops_admin /build/components/netops-admin/src/netops_admin
RUN case "$SOURCE_DATE_EPOCH" in ""|*[!0-9]*) echo "SOURCE_DATE_EPOCH must be the source commit time (git log -1 --format=%ct)" >&2; exit 1;; esac \
    && printf '%s\n' 'SSH_BINARY = "/usr/bin/ssh"' > /build/components/netops-core/src/netops_core/_image.py \
    && find /build -type d -exec chmod 0755 {} + \
    && find /build -type f -exec chmod 0644 {} + \
    && python -m pip wheel --no-deps --no-build-isolation --wheel-dir /dist /build

COPY release/start.c /build/start.c
RUN cc -Os -static -s -Wall -Wextra -Werror -o /dist/netops-start /build/start.c

FROM base AS runtime
COPY --from=builder /dist /dist
# Production contents: no tests, no pip, no IDLE/Tk and no command line scripts of the libraries. authlib (fastmcp OAuth
# proxy), websockets (the gateway runs uvicorn with ws="none") and watchfiles (uvicorn --reload) are never imported;
# rich and pygments stay (fastmcp logs exceptions as rich tracebacks). Kept from the Alpine base: busybox
# (/bin/sh), ca-certificates, tzdata, openssh-client, and apk-tools and
# ensurepip: release/engine-regression.Dockerfile builds its tester FROM this exact image (apk add openssh-server, venv).
RUN umask 022 && python -m pip install --root-user-action=ignore --no-deps --no-index --no-compile /dist/netops-1.0.24-py3-none-any.whl \
    && test -x /usr/bin/ssh \
    && python -m pip check \
    && askpass="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib") + "/netops_core/askpass.py")')" \
    && { printf '%s\n' '#!/usr/local/bin/python -IBu'; tail -n +2 "$askpass"; } > /usr/local/bin/netops-askpass \
    && printf '%s\n' '#!/usr/local/bin/python -IBu' 'from netops.launcher import main' 'raise SystemExit(main(container=True))' > /usr/local/bin/netops \
    && cp /dist/netops-start /usr/local/bin/netops-start \
    && chmod 0755 /usr/local/bin/netops /usr/local/bin/netops-askpass /usr/local/bin/netops-start \
    && python -m pip uninstall --root-user-action=ignore --yes authlib websockets watchfiles pip \
    && stdlib="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && rm -rf /dist "$stdlib/idlelib" "$stdlib/tkinter" "$stdlib/turtle.py" "$stdlib/turtledemo" \
    && cd /usr/local/bin && rm -f cffi-gen-src cyclopts dotenv email_validator fastmcp httpx httpx2 idle idle3 idle3.15 idna \
        jsonschema markdown-it mcp pydoc pydoc3 pydoc3.15 pygmentize uvicorn
USER 0:0
ENTRYPOINT ["/usr/local/bin/netops-start"]
CMD ["serve"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 CMD ["/usr/local/bin/netops", "health"]

# Test image, never published: the production image plus the installed-image unit tests (tests/v1).
# CI builds it on top of the tested production image (--build-context runtime=docker-image://<image>).
FROM runtime AS test
COPY tests/v1 /opt/netops/tests
# Both native CI and the candidate build this stage on the exact image under test.
RUN --network=none --mount=type=bind,target=/repo python -B /repo/release/check_installed.py
RUN find /opt/netops -type d -exec chmod 0755 {} + \
    && find /opt/netops -type f -exec chmod 0644 {} +

# Production image (default target): the runtime stage without tests.
FROM runtime AS production
