"""Approved standalone Junos reboot and verification of the management return."""

from dataclasses import dataclass
import re

from netops_core.api import Rejected

from ..plan import junos

TABLE = "system-reboot"
KIND = "junos-reboot"
COMMAND = "request system reboot"
PROMPT = re.compile(rb"(?m)^[ \t]*Reboot the system[ \t]*\?[ \t]+\[yes,no\][ \t]+\(no\)")
UPTIME = "show system uptime | display json | no-more"
ROUTING_ENGINES = "show chassis routing-engine | display json | no-more"
SCHEDULE = "show system reboot | no-more"
STATUS_READ_SECONDS = 10
RETURN_SECONDS = 900
MIN_RETURN_SECONDS = 60
MAX_RETURN_SECONDS = 3600
WINDOW = "junos_reboot_return_seconds"
UNVERIFIED = "junos_reboot_readback_unverified"


@dataclass(frozen=True)
class Target:
    key: str = TABLE
    write: str = COMMAND


def target(platform, request):
    if (platform, request.op, request.table, request.key) != ("junos", "reboot", TABLE, TABLE) or request.changes:
        raise Rejected(["a Junos reboot needs table and key system-reboot and empty changes"],
                       reason_codes=["action_unsupported"])
    if request.endpoint_impact != TABLE:
        raise Rejected(["endpoint_impact must name system-reboot"], reason_codes=["endpoint_impact_required"])
    return Target()


def _unreadable():
    return Rejected(["Junos boot time or management identity could not be verified"],
                    reason_codes=[UNVERIFIED])


def __getattr__(name):
    if name == "junos_platform_profiles":
        from ..plan import junos_platform_profiles

        return junos_platform_profiles
    raise AttributeError(name)


def _identity(query):
    from ..plan import junos_platform_profiles
    from .exec_junos import _json_root

    version = query(junos_platform_profiles.VERSION).replace("\r", "")
    model = junos_platform_profiles.running_model(version)
    hostnames = re.findall(r"^Hostname: ([A-Za-z0-9][A-Za-z0-9._-]{0,63})$", version, re.M)
    running = junos.running_version(version)
    if len(hostnames) != 1 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}", running):
        raise ValueError("unreadable hostname or version")
    uptime = _json_root(query(UPTIME), "system-uptime-information", "junos")

    def seconds(name):
        row, = uptime[name]
        date, = row["date-time"]
        value = date["attributes"]["junos:seconds"]
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,12}", value):
            raise ValueError("unreadable uptime timestamp")
        return int(value)

    boot, now = seconds("system-booted-time"), seconds("current-time")
    if not 0 < boot <= now:
        raise ValueError("inconsistent boot timestamp")
    return {"hostname": hostnames[0], "model": model, "version": running, "boot_time": boot}, now


def observe(access):
    from netops_core.api import AccessError
    try:
        write, write_now = _identity(access.query)
        check, check_now = _identity(access.check_query)
        if write != check or write_now > check_now:
            raise ValueError("identities or clocks disagree")
        return write, check_now
    except (AccessError, TimeoutError, ValueError, TypeError, KeyError, Rejected):
        raise _unreadable() from None


def prechecks(access, snapshot_text, spec):
    from netops_core.api import AccessError
    from .exec_junos import QUERY_AUTHORIZATION, _json_root, _records, _field, history

    if any(re.match(r"^(?:set|activate|deactivate) (?:groups \S+ )?"
                    r"(?:virtual-chassis|chassis (?:cluster|redundancy))(?: |$)", row)
           for row in snapshot_text.splitlines()):
        raise Rejected(["Junos reboot is limited to one standalone routing engine"],
                       reason_codes=["junos_reboot_scope"])
    try:
        _, _, permissions = junos.authorization(access.query(QUERY_AUTHORIZATION))
        engines = _records(_json_root(access.query(ROUTING_ENGINES), "route-engine-information", "junos-chassis"),
                           "route-engine")
        healthy = (len(engines) == 1 and _field(engines[0], "status") == "OK"
                   and _field(engines[0], "mastership-state") == "master")
        current = history(access)[0]
        schedule = access.query(SCHEDULE).strip()
    except (AccessError, TimeoutError, ValueError, TypeError, KeyError, IndexError, Rejected):
        raise _unreadable() from None
    if "maintenance" not in permissions:
        raise Rejected(["the Junos write account needs maintenance permission"],
                       reason_codes=["write_account_privilege"])
    if not healthy or current.pending or schedule != "No shutdown/reboot scheduled.":
        raise Rejected(["Junos reboot requires a healthy routing engine with no scheduled reboot or pending commit"],
                       reason_codes=["junos_reboot_scope"])
    try:
        if access.apply([junos.SCREEN, "configure", junos.COMPARE_EMPTY, junos.LEAVE], spec) != 4:
            raise _unreadable()
    except AccessError as exc:
        if "was refused by the device" in str(exc):
            raise Rejected(["The Junos configuration is locked or the shared candidate is not empty."],
                           reason_codes=["foreign_config_session"]) from None
        raise _unreadable() from None
    except TimeoutError:
        raise _unreadable() from None
    return ["The standalone routing engine, running version and both management accounts were checked.",
            "The reboot interrupts traffic and management until the device restarts."]


def send(access, spec):
    """Send one confirmation only after the device presents its reboot question."""
    from netops_core.api import AccessError

    sent = False
    previous = access.line_sent

    def track(number):
        nonlocal sent
        if number == 2:
            sent = True
        if previous is not None:
            previous(number)

    access.line_sent = track
    try:
        access.apply([("ask", COMMAND, PROMPT), "yes"], spec)
    except (AccessError, TimeoutError):
        # The device may drop SSH before returning a CLI prompt after yes.
        pass
    finally:
        access.line_sent = previous
    return sent


def new_boot(observed, before, device_requested_at):
    return observed["boot_time"] > before["boot_time"] and observed["boot_time"] >= device_requested_at
