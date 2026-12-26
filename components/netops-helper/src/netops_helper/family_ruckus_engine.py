"""Ruckus parts of the Helper engine: the services handed to the plugin reads.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from collections import namedtuple
from contextlib import closing, contextmanager
from contextvars import ContextVar
import threading

from . import engine as _engine
from . import plugin_host
from .device_logs import is_log_query

_UNLEASHED_LOGIN = ContextVar("helper_unleashed_login", default=None)


# What `show sysinfo` answered at `read_at` (UTC). The command takes 5 seconds on an R610, so a read that only names the
# firmware takes the last answer until `expires` (`_engine._now`). The key is the target, the account and the pinned
# host key. The identity stays in this process and is never written to a disk.
_Identity = namedtuple("_Identity", "model version read_at expires")
_IDENTITY_SECONDS = 300.0
_IDENTITIES: dict[tuple[str, str, int, str, str], _Identity] = {}
_IDENTITIES_LOCK = threading.Lock()


def _redact_ruckus_read(auth, query, output):
    """Ruckus Unleashed output without secret lines and without the labelled secrets inside its events.

    The event texts end up in a timeline or in unparsed lines, so every path that reads them uses the same rule."""
    from .sanitize import redact_ruckus_secrets
    output = redact_ruckus_secrets(output, _engine._redaction_secret_forms(auth))
    rules = plugin_host.ru_layer("disclosure.ruckus_redaction")
    if query == "clients":
        return rules.redact_client_events(output)
    return rules.redact_event_secrets(output) if is_log_query("ruckus_unleashed", query) else output


def _ruckus_ssh():
    """The Ruckus SSH reads (P/ru/read/ssh_ruckus), taken on the first use."""
    return plugin_host.ru_layer("read.ssh_ruckus")


def _ruckus_parse():
    """The parsers of the Unleashed `show` reads (P/ru/read/wifi_parse_ruckus), taken on the first use."""
    return plugin_host.ru_layer("read.wifi_parse_ruckus")


class _RuckusServices:
    """The `services` of `_ruckus_ssh()`: what those reads need of this engine, looked up at each use.

    A name is the engine's own without the leading underscore; `host` is the Helper host and `configuration` is
    H/configuration."""

    _PUBLIC = frozenset({"DeviceCredential", "PolicyScopeError", "READ_QUERIES", "triage_wifi_read"})
    _PRIVATE = frozenset({
        "CONFIG_REDACTION_CHANGED", "SSH_CACHE_LOCK", "SSH_CAPTURE_MAX_BYTES", "SSH_PAGE_CACHE",
        "SSH_READ_TIMEOUT_SECONDS", "SSH_SNAPSHOT_EXPIRED", "SSH_SNAPSHOT_UNNAMED", "TRANSPORT_EXCEPTIONS",
        "charge_command", "cli_refused", "filtered_view", "firmware_fields", "label_preserving_ssh_read",
        "load_continuation", "named_snapshot", "paced_connection", "page_text", "pagination_refused", "read_failure",
        "read_timeout", "redact_output", "redaction_secret_forms", "remember_wtp_ids", "resolve_target_ipv4",
        "run_triage", "ssh_read_state", "store_cached_ssh_output", "transport_error_code", "transport_failure",
        "transport_status", "validate_pagination", "verified_read",
    })

    def __getattr__(self, name):
        if name in self._PRIVATE:
            return vars(_engine)["_" + name]
        if name in self._PUBLIC:
            return vars(_engine)[name]
        if name == "host":
            return plugin_host.host()
        if name == "configuration":
            from . import configuration
            return configuration
        raise AttributeError(name)

    def pty_read(self, auth, platform, command):
        """One Unleashed read. `show sysinfo` renews the remembered identity, a failed read or login removes it."""
        try:
            rc, output = _engine._pty_read(auth, platform, command)
        except Exception:
            self._remember_identity(auth, None, None)
            raise
        if command == _engine.READ_QUERIES[platform]["system_info"].command:
            self._remember_identity(auth, *_ruckus_parse().ruckus_identity(_engine._redact_output(output, auth)))
        return rc, output

    @staticmethod
    def _identity_key(auth):
        return auth.alias, auth.host, auth.port, auth.login, auth.host_key_fingerprint

    def _remember_identity(self, auth, model, version):
        """Replace what is known about the target under any account or key; without a full identity only remove it."""
        with _IDENTITIES_LOCK:
            for key in [key for key in _IDENTITIES if key[0] == auth.alias or key[1:3] == (auth.host, auth.port)]:
                del _IDENTITIES[key]
            if model and version:
                read_at = _engine.datetime.now(_engine.timezone.utc).isoformat(timespec="seconds")
                _IDENTITIES[self._identity_key(auth)] = _Identity(
                    model, version, read_at.replace("+00:00", "Z"), _engine._now() + _IDENTITY_SECONDS)

    def remembered_identity(self, auth):
        """The identity from a read of the last five minutes, None without one. It verifies nothing."""
        with _IDENTITIES_LOCK:
            known = _IDENTITIES.get(self._identity_key(auth))
        return known if known is not None and _engine._now() < known.expires else None

    def audited(self, auth):
        """The operation of an audited call on Unleashed, None on another platform."""
        return self.operation(auth) if getattr(auth, "ssh_platform", None) == "ruckus_unleashed" else None

    @contextmanager
    def operation(self, auth):
        """Bind one Unleashed login for this caller, including its audited subcalls. The first read opens it."""
        current = _UNLEASHED_LOGIN.get()
        if current is not None and current.auth is auth:
            yield current
            return
        login = _ruckus_ssh().UnleashedLogin(auth)
        token = _UNLEASHED_LOGIN.set(login)
        try:
            with closing(login.stack):
                yield login
        finally:
            _UNLEASHED_LOGIN.reset(token)


_RUCKUS = _RuckusServices()
