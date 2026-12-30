"""Persist the adapter's full redacted capture through the configuration history."""
from contextlib import contextmanager
import fcntl
import os

from ..history import store


class CaptureBusy(ValueError):
    pass


class RefusedBackup(dict):
    """Internal distinction for the server. The same receipt codes can occur after a read."""


@contextmanager
def _capture_slot(directory):
    from netops.files import check_regular

    with store.open_directory(directory, root=directory.parent, create=True) as parent:
        fd = os.open(".capture.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     0o600, dir_fd=parent)
        try:
            check_regular(fd, os.getuid())
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise CaptureBusy from None
            yield
        finally:
            os.close(fd)


def capture(auth, arguments):
    from .. import configuration, engine, plugin_host

    requested = arguments["platform"]
    for right in ("read", "compare"):
        configuration.require(auth, requested, right)
    platform = engine._diff_platform(requested)
    response = {"target": auth.alias, "platform": platform, "origin": "backup"}

    def failed(code, **fields):
        return {**response, "ok": False, "status": "failed", "history_retained": False, "error_code": code, **fields}

    if configuration.family_rule(platform, "PLUGIN_RECORDS", False):
        history = plugin_host.family_layer(platform, "read.config_history")
        if code := history.backup_refusal(platform, auth, configuration.fortiadc_history_enabled):
            return RefusedBackup(failed(code))
    started = False
    try:
        directory = configuration._history_directory(auth, platform)
        if directory is None:
            return RefusedBackup(failed("history_not_retained"))
        with _capture_slot(directory), configuration.backup_started():
            started = True
            retained = engine._config_read(auth, platform, "all", True, limit=1, redaction="full",
                                           include_defaults=platform in configuration.family_rule(
                                               platform, "DEFAULTS_IN_BACKUP", ()), persist=True)
    except (CaptureBusy, configuration.ConfigurationCaptureBusy) as exc:
        # CaptureBusy belongs to the archive slot. The adapter takes its own lock before reading the device.
        if started and isinstance(exc, CaptureBusy):
            return failed("configuration_capture_failed")
        return RefusedBackup(failed("capture_busy", retry_after_seconds=30))
    except store.StoreError as exc:
        if not started and exc.reason == "history_unavailable":
            return RefusedBackup(failed("history_unavailable"))
        return failed(exc.reason)
    except engine.PaginationRefused as exc:
        return failed(exc.code)
    except (OSError, ValueError, RuntimeError) as exc:
        if not started and isinstance(exc, OSError) and not isinstance(exc, TimeoutError):
            return RefusedBackup(failed("history_unavailable"))
        transport = engine._transport_cause(exc)
        if transport:
            return failed(transport)
        prefix = str(exc).partition(";")[0]
        if prefix.startswith(("configuration stream-incomplete", "configuration capture-limit-exceeded")):
            return failed("incomplete_output")
        if prefix.startswith(("configuration redaction-", "configuration unverified-")):
            return failed("redaction_unverifiable")
        if prefix.startswith("configuration device-refused"):
            return failed("device_cli_error")
        return failed("configuration_capture_failed")
    if retained.get("history_retained") is not True:
        return failed(retained.get("error_code") or "history_not_retained")
    # The reply names the archive only (no firmware or firmware_support); a config_read of its snapshot_id reports
    # the stored firmware identity and, against the identities listed for config_backup, its firmware_support.
    fields = ("snapshot_id", "captured_at", "bytes", "retention", "identical_to")
    complete = retained.get("configuration_complete") is True
    return {**response, "ok": True, "status": "complete" if complete else "incomplete", "history_retained": True,
            **({} if complete else {"reason": "configuration_visibility_incomplete"}),
            **{key: retained[key] for key in fields if key in retained}}
