"""FortiOS configuration backup over the REST channel (one bounded HTTPS read).

The bounded transport, the argument checks and the certificate pin are the Core module
:mod:`netops_core.transport_rest`. This module adds the FortiOS endpoint, the bearer header, the
checks of the answer and the snapshot with its metadata. Every refusal is an
:class:`netops_core.api.CollectError` carrying the channel event recorded so far; the Auditor
translates it into its own error with the same events. Snapshot, channel event and the event clock
come from the host services (``host.collect``), the typed metadata from :mod:`fortios_audit`.
"""
from __future__ import annotations

import hashlib
from dataclasses import replace

from ..identity import firmware_fortinet
from ..identity.fortios import fortios_config_identity
from netops_core import transport_rest as rest
from netops_core.api import CollectError
from netops_core.host import AuditorHost

from . import fortios_audit

CHANNEL_REST = "fortios-rest"
PLATFORM_FORTIOS = "fortios"
REST_METHOD = "POST"
REST_TARGET = "/api/v2/monitor/system/config/backup?scope=global"
REST_ACCEPT = "text/plain"


def _call(connection, credential, max_bytes):
    return connection.request(
        REST_METHOD,
        REST_TARGET,
        {"Authorization": "Bearer %s" % credential.use(), "Accept": REST_ACCEPT},
        max_bytes,
    )


def collect_fortios_rest(
    device,
    address,
    credential,
    profile,
    tls_fingerprint=None,
    timeout=rest.REST_TIMEOUT_SECONDS,
    max_response_bytes=rest.REST_MAX_BODY_BYTES,
    opener=None,
    now=None,
    *,
    host: AuditorHost,
) -> tuple:
    collect = host.collect
    rest.checked_text("device", device)
    rest.checked_text("profile", profile)
    name, port, source = rest.rest_target(address)
    pin = rest.checked_tls_fingerprint(tls_fingerprint)
    seconds = rest.checked_timeout(timeout)
    budget = rest.checked_budget(max_response_bytes)
    rest.checked_credential(credential)
    connect = rest.open_connection if opener is None else opener
    request = "%s %s%s" % (REST_METHOD, source, REST_TARGET)
    clock = rest.clock(now)
    started_at = collect.moment(clock)

    def failed(digest=collect.EMPTY_SHA256, size=0):
        return collect.finished(
            device, request, started_at, clock, digest, size, collect.OUTCOME_FAILED, CHANNEL_REST
        )

    try:
        connection = connect(name, port, seconds, pin is not None)
    except Exception as error:
        raise CollectError("cannot open %s: %s" % (source, error), failed()) from None
    try:
        rest.verified(connection, pin, source, failed)
    except CollectError:
        rest.closed(connection)
        raise
    except Exception as error:
        rest.closed(connection)
        raise CollectError(
            "cannot read the certificate of %s (%s)" % (source, type(error).__name__), failed()
        ) from None
    try:
        answer = _call(connection, credential, budget)
    except rest.ResponseTooLarge:
        raise CollectError(
            "%s %s answered with more than %d bytes, the collector read no further"
            % (REST_METHOD, source, budget),
            failed(),
        ) from None
    except Exception as error:
        raise CollectError(
            "%s %s failed (%s)" % (REST_METHOD, source, type(error).__name__), failed()
        ) from None
    finally:
        rest.closed(connection)
    try:
        status, body = answer
    except (TypeError, ValueError):
        raise CollectError(
            "the rest channel must answer with status and body, got %s" % type(answer).__name__,
            failed(),
        ) from None
    if not isinstance(body, (bytes, bytearray)):
        raise CollectError(
            "the rest channel must answer with bytes, got %s" % type(body).__name__, failed()
        )
    data = bytes(body)
    digest = hashlib.sha256(data).hexdigest()
    if len(data) > budget:
        raise CollectError(
            "%s %s answered with more than %d bytes, the collector read no further"
            % (REST_METHOD, source, budget),
            failed(digest, len(data)),
        )
    if status != 200:
        raise CollectError(
            "%s %s returned http status %s" % (REST_METHOD, source, status),
            failed(digest, len(data)),
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CollectError(
            "snapshot is not valid UTF-8 (%s): %s" % (source, error.reason),
            failed(digest, len(data)),
        )
    firmware_fortinet.observe_fortios_config(device, text)
    event = collect.finished(
        device, request, started_at, clock, digest, len(data), collect.OUTCOME_OK, CHANNEL_REST
    )
    snapshot = collect.Snapshot(
        device=device,
        platform=PLATFORM_FORTIOS,
        channel=CHANNEL_REST,
        source=source,
        sha256=digest,
        size_bytes=len(data),
        collected_at=event.finished_at,
        profile=profile,
        text=text,
    )
    metadata = fortios_audit.snapshot_metadata(snapshot, {}, {}, host=host)
    snapshot = replace(
        snapshot, metadata=replace(metadata, identity=fortios_config_identity(text))
    )
    return snapshot, event
