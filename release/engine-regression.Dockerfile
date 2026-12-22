ARG NETOPS_TEST_IMAGE=netops-test-image-required
FROM python:3.15.3-alpine3.24@sha256:6947c3eacf26112c4cfe9197abade4e09c985bf27213f8be46a86e0c7a51a71e AS netops-test-image-required
RUN echo 'NETOPS_TEST_IMAGE is required: build with --build-arg NETOPS_TEST_IMAGE=<complete production image reference>' >&2 && exit 1
FROM ${NETOPS_TEST_IMAGE}
USER 0:0
RUN python -m venv --system-site-packages /testenv
COPY requirements-test.lock /test-requirements.lock
# Match the SSH daemon to the OpenSSH client installed in the product image.
RUN --mount=type=secret,id=extra_ca,required=false --mount=type=tmpfs,target=/run/netops-ca \
    if [ -s /run/secrets/extra_ca ]; then cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /run/netops-ca/ca.pem && export PIP_CERT=/run/netops-ca/ca.pem SSL_CERT_FILE=/run/netops-ca/ca.pem; fi \
    && ssh_client=$(apk --no-network list --installed openssh-client-common | awk 'NR == 1 {print $1}') \
    && apk add --no-cache "openssh-server=${ssh_client#openssh-client-common-}" && /testenv/bin/python -m pip install \
        --no-cache-dir --only-binary=:all: --require-hashes -r /test-requirements.lock \
    && /testenv/bin/python -m pip check
COPY components /repo/components
COPY docs /repo/docs
COPY scripts /repo/scripts
COPY src /repo/src
COPY tests /repo/tests
COPY release/api_changes.py release/engine_regression.py release/unit_shards.py release/notes-*.md /repo/release/
COPY release/acceptance/api-changes-*.json release/acceptance/verify_state.py /repo/release/acceptance/
COPY release/tests/support/parity_record.py /repo/release/tests/support/
COPY release/tests/fixtures/parita-1.0.23/zaznamy/zaznamy.json release/tests/fixtures/parita-1.0.23/zaznamy/hranice.json /repo/release/tests/fixtures/parita-1.0.23/zaznamy/
COPY README.md CHANGELOG.md SECURITY.md LICENSE pyproject.toml requirements.lock requirements.in /repo/
RUN mkdir -p /run/sshd \
    && addgroup -S -g 51999 netops-ssh-test \
    && adduser -S -D -H -u 51999 -G netops-ssh-test -s /bin/sh netops-ssh-test \
    && printf '%s\n' 'netops-ssh-test:*' | chpasswd -e \
    && chmod -R a+rX,go-w /repo \
    && mkdir -p /opt/netops-test-fixtures \
    && printf '{}\n' > /opt/netops-test-fixtures/owner-only \
    && chmod 0600 /opt/netops-test-fixtures/owner-only
ENV HOME=/repo TMPDIR=/tmp NETOPS_REQUIRE_RUNTIME_TESTS=1
USER 51999:51999
HEALTHCHECK NONE
ENTRYPOINT ["/testenv/bin/python", "-B", "/repo/release/engine_regression.py"]
