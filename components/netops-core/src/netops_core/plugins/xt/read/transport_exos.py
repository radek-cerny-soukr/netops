"""The Extreme part of the Helper transport: the identity and the log evidence of Switch Engine (EXOS) reads and the
refusals of Fabric Engine reads.

The role keeps the shared order of the read and asks these at fixed points. What a function needs of the role (the
device read, the refusal check, the health rules, the exception class) is a parameter; `platform` is the catalogue
name and `holder` the read scope of the call or None."""

import re

from netops_core import firmware_warnings
from netops_core.transport_lanes import TRANSPORT_EXEC, TRANSPORT_PTY

from . import log_exos
from .query_catalog import catalog_fabric_engine, extreme
from ..identity import firmware_extreme

# The platforms whose configuration read takes the output as a stream, and those whose stderr carries CLI refusals.
STREAMING_PLATFORMS = frozenset({"exos"})
STDERR_PLATFORMS = frozenset({"exos"})
# The platforms whose enrolled host_key is used without a scan.
ENROLLED_KEY_PLATFORMS = frozenset({"exos"})


def refuse_direct_read(platform):
    if platform == "fabric_engine":
        raise ValueError("Fabric Engine reads require an authorized catalogue query")


def require_snapshot_access(platform, query, auth, *, refusal):
    """Refuse a Fabric Engine configuration snapshot with `refusal` unless the account is enrolled for it."""
    if platform == "fabric_engine":
        if query in catalog_fabric_engine.SNAPSHOT_QUERIES and (
                auth.account_role != "admin-bounded" or "read" not in auth.read_inventory.get("config_access", ())):
            raise refusal("Fabric Engine snapshots require admin-bounded config_access read")


def identity_version(platform, version, status):
    """The OS version of a confirmed identity; EXOS prints the full build in `show version`."""
    if platform == "exos":
        return firmware_extreme.exos_version(status.replace("\r", "")) or version
    return version


def keep_identity(platform, holder, identity, status, *, health, warning_model):
    """Keep what a log read needs of the confirmed identity; `warning_model()` completes the firmware warning."""
    if platform != "exos" or holder is None:
        return
    if holder.get("exos_log_history"):
        holder["exos_log_identity"] = (identity, status)
        holder["exos_log_firmware"] = health.exos_firmware(
            identity, status, extreme.LOG_HISTORY, health.EXOS_LOG_TESTED)
    if holder.get("exos_model"):
        warning_model()


def log_history_read(auth, platform, command, holder, *, read, refused, evidence, health):
    """The log history read of EXOS between its clock and its retention evidence; None for any other read.

    `read(command)` reads the device, `refused(output)` is the refusal check of the role and `evidence(command, parse)`
    an optional read that keeps only what `parse` returns."""
    if holder is None or not (source := holder.get("exos_log_history")):
        return None
    holder["exos_log_clock"] = evidence(extreme.QUERIES["switch"].command, log_exos.exos_log_clock)
    # show version names no model; the System Type of this show switch completes the firmware support
    # (the Switch Engine builds of universal hardware are tested per model).
    log_identity, version_text = holder.pop("exos_log_identity", (None, None))
    if log_identity is not None and log_identity.get("model") is None and (
            model := firmware_warnings.observed_model(auth.alias)) is not None:
        holder["exos_log_firmware"] = health.exos_firmware(
            {**log_identity, "model": model}, version_text, extreme.LOG_HISTORY, health.EXOS_LOG_TESTED)
    rc, output = read(command)
    if rc == 0 and not refused(output):
        # Read retention after the selected window, so an older row still retained is evidence
        # for the earlier capture. The validated source selects one of two fixed reads.
        retained_command = {
            "memory-buffer": extreme.QUERIES["log_messages"].command,
            "nvram": "show log messages nvram",
        }[source]
        holder["exos_log_oldest"] = evidence(retained_command, log_exos.exos_log_oldest)
    return rc, output


SSH_TRANSPORTS = {"exos": TRANSPORT_EXEC, "fabric_engine": TRANSPORT_PTY}
# Prefixes for the shared output classifier, which also handles captures
# without a known platform. The transport itself checks whole lines below.
PERMISSION_PREFIX = r"This user does not have permissions for this command"
UNSUPPORTED_PREFIX = r"Method is not implemented on this platform\."

CLI_REFUSALS = {
    "exos": re.compile(
        rf"(?mi)^[ \t]*(?:{PERMISSION_PREFIX}\."
        r"|Error:[ \t]+Permission denied\.?"
        rf"|{UNSUPPORTED_PREFIX}"
        r"|%%[ \t]+(?:Invalid input detected|Unrecognized command|Incomplete command|Ambiguous command)[^\r\n]*+)[ \t]*\r?$"
    ),
}


def enrolled_key(platform, auth):
    return getattr(auth, "host_key", None) and platform in ENROLLED_KEY_PLATFORMS


def planned_exec(platform, context):
    return context.get() if platform == "exos" else None


def streams(platform):
    return platform in STREAMING_PLATFORMS
