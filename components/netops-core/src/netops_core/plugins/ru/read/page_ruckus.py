"""Ruckus in an SSH read page of the Helper: the page steps of Unleashed and the read of ZoneFlex.

The step functions take the state `p` of the read at the fixed points of the page. `engine` is the Helper engine; its
names are read from it at each use."""

from __future__ import annotations


def vendor_text(engine, p, ruckus_config_allowlist):
    if p.normalized == "ruckus_unleashed" and not p.device_log:
        if p.ruckus_settings:
            p.ruckus_config_refused = engine._cli_refused(p.normalized, p.output, command=p.command)
            p.output = "" if p.ruckus_config_refused else ruckus_config_allowlist(
                p.output, engine._redaction_secret_forms(p.auth))
        else:
            p.output = engine._redact_ruckus_read(p.auth, p.query, p.output)


def mask(engine, p, redact_log_secrets):
    """The masked text of a settings listing; None leaves the text to the common masking."""
    if p.ruckus_settings:
        # The listing was classified by `ruckus_config_allowlist` (as in `config_read`); recheck the
        # session values with the rule that keeps labels, section headings and blank values.
        return redact_log_secrets(p.output, engine._redaction_secret_forms(p.auth))
    return None


def masked_text(engine, p):
    if p.ruckus_settings and not p.ruckus_config_refused:
        p.ruckus_wifi = engine._ruckus_ssh()._ruckus_wifi_payload(p.auth, p.query, p.cleaned, services=engine._RUCKUS)


def identity(engine, p):
    if p.normalized == "ruckus_unleashed" and not p.offset:
        found = (engine._ruckus_parse().ruckus_identity(p.cleaned) if p.query == "system_info"
                 else engine._ruckus_ssh().firmware_identity(p.auth, services=engine._RUCKUS))
        p.labels.update(engine._ruckus_ssh()._ruckus_firmware_fields(p.auth, *found, services=engine._RUCKUS))


def response(engine, p, result, sanitize_object):
    if p.ruckus_wifi is not None:
        # The structured settings come from the scoped listing. Recheck known session values on every page.
        result.update(sanitize_object(p.ruckus_wifi, engine._redaction_secret_forms(p.auth)))


def cache_labels(p, cache_labels):
    if p.ruckus_wifi is not None:
        cache_labels["_ruckus_wifi"] = p.ruckus_wifi


def standalone_read(engine, auth, query, parameters, offset, max_bytes, content_sha256):
    """ZoneFlex has its own read, without the common steps."""
    return engine._ruckus_ssh()._zoneflex_ssh_read(auth, query, parameters, offset, max_bytes, content_sha256,
                                                   services=engine._RUCKUS)
