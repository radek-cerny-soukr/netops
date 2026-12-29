"""Cisco NX-OS execution adapter (measured on Nexus 9000v N9K-C9300v, NX-OS 9.3(12), private measurement record).

NX-OS 9.3(12) has no commit timer and no EEM timer event; the only session-independent timed return is a one-time
job of `feature scheduler` that rolls the running configuration back to a checkpoint file. The safeguard is installed
before the change, in one interactive session, in this order:

1. `scheduler job name L` with `rollback running-config file bootflash:L.chk atomic`, `scheduler schedule name L` with
   `job name L` and `time start +M` (the scheduler parser accepts a file that does not exist yet; it refuses a named
   checkpoint that does not exist);
2. `checkpoint file bootflash:L.chk`: the checkpoint holds the job and the schedule, so the rollback patch never has to
   delete the running job (a job created after its checkpoint blocks the scheduler until `no feature scheduler`).
   The immediate return rolls back to the same file.

Ownership: the name L must be free of every object right before the installation, and an
object is the own one only when the line that creates it was answered without an error in the own session. Admin
notes that line by line in record["safeguard"]["own"] and the journal saves each note at once (INSTALL_JOURNAL);
every removal touches only own objects, so a foreign object of the same name is never deleted.

Interrupted or unverified installation: as long as the change was not sent, the safeguard is discarded
at once (discard_installation, also by recover): a pending own schedule is removed first, then the own job and the file.
A job that runs before its checkpoint file exists fails, changes nothing and is removed like any other (measured). When
the removal fails or an object is not proven own, the operation ends unknown with the manual procedure
(manual_cleanup); Admin never sends `no feature scheduler`.

Protection during the whole change: Admin never reads the device clock. The job runs at the next whole
minute plus M-1 minutes after the device took `time start +M`, so at least M-1 minutes after the installation
started; Admin counts that on its monotonic clock from the moment before the installation (TIMER_WATCH in
execute.py), 2 % shorter for the drift of the device clock, and never longer than the lead the device itself shows
(the schedule time less the time of the answer to the name check, both on the device clock). Before the change is written
the own schedule must still be pending with enough time left for the write, the readback and the confirmation
margin; every line is sent only while LINE_MARGIN_SECONDS are left. A failed write or readback is returned at once by
the command of the job, `rollback running-config file bootflash:L.chk atomic` (measured 14 s; it returns the
description, the admin state and the access VLAN and keeps the pending job and schedule), while REVERT_NOW_SECONDS of
the timer are left; otherwise, and for the enrollment self-test and recover, the job is awaited by reading the
scheduler, and when the object is still not in its state before after the job ran (a late line, or a change of
someone else after the return), the same rollback is tried before giving up. `configure replace... commit-timeout`
is never used, because its automatic return leaves a changed access VLAN in place (measured).

Recover decides by the state of the scheduler (`show scheduler schedule name L`, `show scheduler
logfile`, `show rollback log`), never by the device clock, limited on the monotonic clock of Admin.

The schedule has a granularity of one minute; Admin takes M = ceil(safeguard_seconds / 60) + 1. The rollback returns
the WHOLE running configuration to the checkpoint, so a change of someone else made in the window is returned too.
Confirmation removes the schedule, then the job, then the file; `copy running-config
startup-config` runs only after it. The same removal (after the run: job first, repeated while the switch answers
"schedule in progress") cleans up after the job ran.

`feature scheduler` is a precondition of the switch, enabled once by its administrator: Admin never enables or
disables it (`no feature scheduler` creates a system checkpoint and evicts the oldest of the five).
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import re
import time

import netops_core.plugins.cs.plan.cisco_routing as cisco_routing
import netops_core.plugins.cs.adapter.cisco_endpoint_neighbors as cisco_endpoint_neighbors
import netops_core.plugins.cs.plan.nxos as nxos
import netops_core.plugins.cs.adapter.nxos_clear as nxos_clear
import netops_core.plugins.cs.adapter.cisco_forwarding_guard as cisco_forwarding_guard
import netops_core.plugins.cs.adapter.cisco_identity as cisco_identity
import netops_core.plugins.cs.plan.cisco_port_settings as cisco_port_settings
from ..disclosure import secret_syntax_cisco as cisco
from netops_core import firmware_warnings, jsontext
from netops_core.api import (
    ANSWER_UNREADABLE, DEVICE_STATE_CHANGED, PRECONDITION_FAILED, Rejected, SnapshotRejected,
)
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.plan_state import _refuse_clear

FIRING_OBSERVED = True
# the safeguard is watched on the monotonic clock of Admin and by reading the scheduler, never by the device clock
# (execute.py: TIMER_WATCH); record["safeguard"]["fire_at"] says so, the device time of the job is in device_time
TIMER_WATCH = True
FIRE_AT_TEXT = "device scheduler job"
# install_safeguard notes the own objects line by line and execute.py saves each note at once
INSTALL_JOURNAL = True
# the immediate rollback leaves the job, the schedule and the file; execute.py removes them after the proven return
REVERT_NOW_KEEPS_SAFEGUARD = True
# after the job ran, an object that is not in its state before is returned by the same rollback
REVERT_AFTER_EXPIRY = True
# the immediate rollback took 14 s measured (20 s together with the job), with login, the snapshot and the readback of
# the result about 30 s; with less than this of the own timer left the job is awaited instead
REVERT_NOW_SECONDS = 60
# the device clock drift was not measured on NX-OS; the allowance of the IOS adapter (1.7 % measured on IOSv) is used
DRIFT_FRACTION = 0.02
# a write session: login 2.5 s + at most 5 lines (measured well under 1 s each)
WRITE_BUDGET_SECONDS = 20
# the snapshot (ssh exec show running-config), the account check, three reads of the check account and the final
# snapshot, each its own ssh login of about 2-2.5 s
READBACK_BUDGET_SECONDS = 40
# a configuration line is sent only while this much of the own timer is left
LINE_MARGIN_SECONDS = 15
# the enrollment self-test proves the timed return: `time start +2` is the shortest countdown that protects the change
# for a whole minute
ENROLLMENT_SECONDS = 60
QUERY_RUNNING = "show running-config"
QUERY_VERSION = "show version"
QUERY_FEATURE = "show feature"
QUERY_DIFF = "show running-config diff"
QUERY_SESSIONS = "show configuration session summary"
QUERY_ROLLBACK_VERIFY = "show rollback log verify"
QUERY_ROLLBACK_EXEC = "show rollback log exec"
QUERY_CHECKPOINTS = "show checkpoint summary user"
QUERY_SCHEDULER = "show running-config scheduler"
QUERY_SCHEDULER_LOG = "show scheduler logfile"
QUERY_FILES = "dir bootflash:"
FILES_END = "Usage for bootflash:"
QUERY_TRUNKS = "show interface trunk"
QUERY_LLDP = "show lldp neighbors"
QUERY_USERS = "show users"
QUERY_SSH_SOCKETS = "show sockets connection tcp foreign %s"
QUERY_DESCRIPTIONS = "show interface description"
QUERY_CHANNELS = "show port-channel summary | json"
QUERY_VPC = "show vpc brief | json"
QUERY_KEEPALIVE = "show vpc peer-keepalive | json"
# the port check of a one-shot action in admin_gate enforce (port_guard): the switch-wide spanning-tree root ports,
# read only for a port without a discovery neighbor, and the management path of the Admin session (route, ARP, MAC
# address table), read for such a port and for a port with an identified access point, phone or station
QUERY_STP_ROOT = "show spanning-tree root | no-more"
QUERY_ROUTE = "show ip route %s vrf %s | no-more"
QUERY_ARP = "show ip arp %s vrf %s | no-more"
QUERY_FDB = "show mac address-table address %s vlan %s | no-more"
OUT_OF_BAND = "mgmt0"
HOLD_SECONDS = 5
LINK_WAIT_SECONDS = 30
BOUNCE = "port-bounce"
TABLES = {BOUNCE: nxos.BOUNCE_TABLE}
# after the job ran, NX-OS refuses to delete the schedule for a while ("schedule in progress", measured ~1.5 min
# after the run, deleted ~3 min after it)
CLEANUP_PAUSE_SECONDS = 20
CLEANUP_LIMIT_SECONDS = 300
IN_PROGRESS = "in progress"
PAUSE = time.sleep
MONTHS = nxos.MONTHS
RUN_ONCE = re.compile(r"^Schedule Type\s*:\s*Run once on [A-Z][a-z]{2} ([A-Z][a-z]{2}) +([0-9]{1,2}) "
                      r"([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4})\s*$", re.MULTILINE)
SCHEDULE_NAME = re.compile(r"^Schedule Name\s*:\s*(\S+)\s*$", re.MULTILINE)
LAST_EXECUTION = re.compile(r"^Last Execution Time\s*:\s*(.+?)\s*$", re.MULTILINE)
EXECUTION_COUNT = re.compile(r"^Execution count\s*:\s*([0-9]+)\s*$", re.MULTILINE)
ROLLBACK_START = re.compile(r"^Start Time\s*:\s*[A-Z][a-z]{2}, ([0-9]{2}):([0-9]{2}):([0-9]{2}) +([0-9]{1,2}) "
                            r"([A-Z][a-z]{2}) ([0-9]{4})\s*$", re.MULTILINE)
CHECKPOINT_ROW = re.compile(r"^[0-9]+\) (\S+):\s*$", re.MULTILINE)
FILE_ROW = re.compile(r"^\s*[0-9]+\s+[A-Z][a-z]{2}\s+[0-9]{1,2}\s+[0-9:]{8}\s+[0-9]{4}\s+(\S+)\s*$", re.MULTILINE)
NO_SESSIONS = "There are no active configuration sessions"


def _read(access, command: str) -> str:
    """The answer of a write-account query whose refusal text the adapter judges itself ("Error: entry not found",
    "ERROR: Log Not Available", "VLAN N not found"): NX-OS may end such an exec command with a nonzero status."""
    query_status = getattr(access, "query_status", None)
    if query_status is None:
        return access.query(command)
    _status, text = query_status(command)
    return text


def _line_seconds(text: str) -> float:
    # Reserve 15 seconds of the return budget for the checks around the rollback.
    return REVERT_NOW_SECONDS - 15 if text.startswith("rollback running-config file ") else 30


def prompt_spec(hostname: str):
    # NX-OS 9.3(12) on Nexus 9300v writes a carriage return before the hostname in
    # each interactive prompt. Configuration modes append a suffix before "# ".
    return current_host(Role.ADMIN).execute.PromptSpec(anchor=("\r%s" % hostname).encode("ascii"), ends=(b"# ",),
                                                      continuation=None, error=nxos.cli_error, seconds=_line_seconds)


def safeguard_label(change_id: str) -> str:
    return nxos.safeguard_label(change_id)


def checkpoint_file(label: str) -> str:
    return "bootflash:%s.chk" % label


def rollback_line(label: str) -> str:
    """The return to the checkpoint file, sent by the job and by the immediate return."""
    return "rollback running-config file %s atomic" % checkpoint_file(label)


def hostname(access, snapshot_text: str) -> str:
    return nxos.load(snapshot_text, None).hostname


ACCOUNT_LINES = ("username ", "aaa ", "no aaa ")


def accounts_check(access, device, snapshot_text) -> str:
    snapshot = nxos.load(snapshot_text, None)
    present = sorted({line.split()[1] for line in snapshot.lines
                      if line.startswith("username ") and len(line.split()) >= 2})
    if present != sorted(device.accounts):
        raise Rejected(["the switch accounts differ from the expected list (%d present, %d expected)"
                        % (len(present), len(device.accounts))], reason_codes=[DEVICE_STATE_CHANGED])
    lines = [line for line in snapshot.lines if line.startswith(ACCOUNT_LINES)]
    for block in snapshot.blocks:
        if block.header.startswith("role name "):
            lines.extend([block.header] + block.children)
    return hashlib.sha256("\n".join(sorted(lines)).encode("utf-8")).hexdigest()


def sessions(text: str) -> list:
    """Names of the open configuration sessions in show configuration session summary."""
    if NO_SESSIONS in text:
        return []
    if "Session Manager Database" not in text:
        raise Rejected(["the configuration session list is not readable"], reason_codes=[ANSWER_UNREADABLE])
    rows, started = [], False
    for line in text.replace("\r", "").split("\n"):
        if set(line.strip()) == {"-"}:
            started = True
            continue
        if not started or not line.strip() or line.startswith("Number of active") or line.startswith("Name "):
            continue
        rows.append(line.split()[0])
    return rows


def rollback_running(text: str) -> bool:
    """A rollback or configure replace that started and has not ended (show rollback log verify)."""
    if "Log Not Available" in text:
        return False
    return "Start Time UTC" in text and "End Time UTC" not in text


def prechecks(access, device, snapshot_text, spec, *, saving=False, untimed=False) -> list:
    """untimed: a change without the timed return that Admin saves, so only the scheduler is not needed."""
    reasons = []
    # The version line of the running configuration names the release that runs (the same as show version, which takes
    # 4-5 s on a Nexus 9000v); the warning about an untested release needs nothing else.
    running = nxos.firmware_of(snapshot_text)
    firmware_warnings.observe(device.name, "nxos", running)
    if device.firmware and running != device.firmware:
        reasons.append("the switch runs NX-OS %s, not the configured %s" % (running, device.firmware))
    # the running configuration names every enabled feature that is off by default
    if not (saving or untimed) and "feature scheduler" not in (line.rstrip() for line in snapshot_text.splitlines()):
        raise Rejected(["feature scheduler is not enabled on the switch; the timed return of Admin needs it. Its "
                        "administrator enables it once (configure terminal, feature scheduler, end, copy "
                        "running-config startup-config) and leaves it enabled: Admin never enables or disables it, "
                        "because every 'no feature scheduler' creates a system checkpoint and evicts the oldest"],
                       reason_codes=["scheduler_feature_disabled"])
    unsaved = not saving and access.query(QUERY_DIFF).strip()
    save_prechecks(access)
    if unsaved:
        raise Rejected([*reasons, "the switch has unsaved configuration changes (show running-config diff is not "
                        "empty); " + ("Admin saves the configuration after its change" if untimed
                                      else "the timed return would roll them back too")],
                       reason_codes=["unsaved_configuration", *([PRECONDITION_FAILED] if reasons else [])])
    return reasons


def save_prechecks(access):
    open_sessions = sessions(access.query(QUERY_SESSIONS))
    if open_sessions:
        raise Rejected(["%d configuration sessions are open on the switch" % len(open_sessions)],
                       reason_codes=["foreign_config_session"])
    if rollback_running(_read(access, QUERY_ROLLBACK_VERIFY)):
        raise Rejected(["a rollback or configure replace is running on the switch"],
                       reason_codes=["rollback_in_progress"])


def routing_management(access, snapshot):
    try:
        _require_oob_management(access, snapshot)
    except current_host(Role.ADMIN).access.AccessError as exc:
        code = ("cisco_routing_read_timeout" if re.search(r"timeout|timed out|within", str(exc), re.I)
                else "cisco_routing_read_unreadable")
        raise cisco_routing.refuse("the NX-OS management VRF could not be read", code) from None


def _contextual_routing_prechecks(access, snapshot, plan, interfaces):
    import netops_core.plugins.cs.plan.cisco_acl_objects as cisco_acl_objects
    import netops_core.plugins.cs.plan.cisco_vrf_profiles as cisco_vrf_profiles
    import netops_core.plugins.cs.plan.nxos_overlay_profiles as nxos_overlay_profiles

    def inspect(read):
        users = read(QUERY_USERS)
        peer = nxos.ssh_session_peer(users)
        vrf = nxos.ssh_session_vrf(read(QUERY_SSH_SOCKETS % peer), peer)
        address = nxos.unmap_ipv4(peer)
        if address.version != 4 or vrf != "management" or nxos._interface_vrf(snapshot, "mgmt0") != vrf:
            raise cisco_routing.refuse("an out-of-band IPv4 SSH path is required", "port_management_interface")
        try:
            egress = cisco_forwarding_guard._nxos_egress(
                lambda command: cisco_port_settings._read(read, "nxos", command), address, vrf, snapshot)
        except Rejected as exc:
            if exc.reason_codes != ["port_management_interface"]:
                raise
            egress = set()
        except ValueError:
            egress = set()
        if egress != {"mgmt0"}:
            raise cisco_routing.refuse("the SSH peer route does not resolve uniquely through mgmt0",
                                       "port_management_interface")
        endpoints = {address, *(entry.ip for entry in cisco_routing.interface_networks(snapshot, "mgmt0"))}
        if plan["table"] in cisco_acl_objects.TABLES and cisco_acl_objects.uses(snapshot, plan["key"])[2]:
            if len(endpoints) < 2:
                raise nxos.unreadable("management IPv4 address for the VTY ACL check")
            for line in users.splitlines():
                if "session=ssh" not in line:
                    continue
                match = re.search(r"\(([^()\s]+)\)\s+session=ssh\s*\*?\s*$", line)
                if not match:
                    raise nxos.unreadable("the source of an established SSH session")
                try:
                    endpoints.add(nxos.unmap_ipv4(ipaddress.ip_address(match[1])))
                except ValueError:
                    raise nxos.unreadable("the source of an established SSH session") from None
        return endpoints

    try:
        endpoints = access.with_interactive_reader(prompt_spec(snapshot.hostname), inspect)
    except (current_host(Role.ADMIN).access.AccessError, TimeoutError) as exc:
        code = ("cisco_routing_read_timeout" if isinstance(exc, TimeoutError)
                or re.search(r"timeout|timed out|within", str(exc), re.I) else "cisco_routing_read_unreadable")
        raise cisco_routing.refuse("the NX-OS SSH peer route could not be read", code) from None

    table, key = plan["table"], plan["key"]
    if (table in (nxos_overlay_profiles.PEER, nxos_overlay_profiles.PEER_FAMILY)
            and cisco_routing.ipv4(key.split(":")[1]) in endpoints):
        raise cisco_routing.refuse("the EVPN peer is an SSH endpoint", "port_management_interface")
    if table in cisco_acl_objects.TABLES:
        cisco_acl_objects.protect_vty("nxos", snapshot, plan, endpoints)
    read = access.query_status
    if table in (nxos_overlay_profiles.VLAN, nxos_overlay_profiles.MEMBER, nxos_overlay_profiles.VRF_MEMBER):
        trunks = nxos.trunk_ports(cisco_routing.read_operational(read, QUERY_TRUNKS))
        nxos_overlay_profiles.protect_trunks(snapshot, table, key, trunks)
    for name in sorted(interfaces):
        if cisco_vrf_profiles.PORT.fullmatch(name):
            status = nxos.status_row(cisco_routing.read_operational(read, "show interface " + name + " status"), name)
            if status is None or status["vlan"] != "routed":
                raise nxos.unreadable("routed endpoint mode and status")
            if status["status"] not in ("notconnec", "notconnect", "disabled"):
                raise cisco_routing.refuse("the active routed link could be an uplink", "port_uplink")
        elif nxos.SVI.fullmatch(name) and table not in nxos_overlay_profiles.TABLES:
            if nxos.svi_operational(cisco_routing.read_operational(read, "show interface " + name), name):
                raise cisco_routing.refuse("the active SVI could carry uplink traffic", "port_uplink")


def plan_prechecks(access, device, plan, snapshot_text="", *, undo=False, pending_vlans=(), pending_ports=(),
                   earlier=()) -> list:
    if plan["table"] in cisco_port_settings.TABLES:
        return cisco_port_settings.live_prechecks(access, device, plan, snapshot_text)
    if cisco_identity.supports(plan.get("platform"), plan["table"]):
        return cisco_identity.live_prechecks(access, device, plan, snapshot_text)
    table = plan["table"]
    if cisco_routing.registered("nxos", table):
        key = plan["key"]
        snapshot = nxos.load(snapshot_text, plan["firmware"])
        if cisco_routing.forwarding_profile("nxos", table):
            return cisco_forwarding_guard.prechecks(access, device, snapshot, plan)
        before, after = (plan["predicted"][side] for side in ("before", "after"))
        interfaces = cisco_routing.affected("nxos", snapshot, table, key, before, after)
        if table in cisco_routing.contextual_tables():
            _contextual_routing_prechecks(access, snapshot, plan, interfaces)
        elif interfaces or table == "bgp-network":
            routing_management(access, snapshot)
        notes = cisco_routing.live_prechecks(access, device, plan, snapshot)
        plan["prechecks"].extend(notes or ["The check account read the operational routing views"])
        return []
    if table in nxos.ACL_TABLES:
        acl_plan_prechecks(access, plan, snapshot_text)
        return []
    if table == nxos.SAVE_TABLE or table in nxos.SERVICE_TABLES:
        return []
    if table in nxos.STATE_TABLES:
        return state_prechecks(access, plan, snapshot_text)
    try:
        if table == nxos.VLAN_TABLE:
            vlan_prechecks(access, plan, pending_ports=pending_ports)
            return []
        if table in nxos.LINK_TABLES and table != nxos.BOUNCE_TABLE:
            link_prechecks(access, device, plan, nxos.load(snapshot_text, plan["firmware"]), earlier=earlier)
            return []
        return port_prechecks(access, device, plan, snapshot_text, undo=undo, pending_vlans=pending_vlans)
    except current_host(Role.ADMIN).access.AccessError as exc:
        if re.search(r"timed out|timeout", str(exc), re.IGNORECASE):
            raise Rejected(["the NX-OS port or VLAN preflight read timed out"],
                           reason_codes=["nxos_l2_read_timeout"]) from exc
        raise nxos.unreadable("NX-OS port or VLAN preflight response") from exc


def vlan_prechecks(access, plan, *, pending_ports=()):
    key = plan["key"]
    answer = access.query("show system vlan reserved")
    current = re.findall(r"^system current running vlan reservation: (\d+)-(\d+)\s*$", answer, re.MULTILINE)
    future = re.findall(r"^system future running vlan reservation: (\d+)-(\d+)\s*$", answer, re.MULTILINE)
    if len(current) != 1 or len(future) > 1 or any(not 1 <= int(low) <= int(high) <= 4095
                                                   for low, high in current + future):
        raise nxos.unreadable("current and future VLAN reservations")
    if any(int(low) <= int(key) <= int(high) for low, high in current + future):
        raise Rejected(["VLAN %s is in a device reservation" % key], reason_codes=["vlan_reserved"])
    command = "show vlan id %s" % key
    shown = nxos.vlan_status(_read(access, command), key)
    before = plan["predicted"]["before"]
    if shown is not None and (set(shown["ports"]) - set(pending_ports)
                              or nxos.learned_macs(access.query("show mac address-table vlan " + key))):
        raise Rejected(["VLAN %s has port membership or MAC entries" % key], reason_codes=["vlan_in_use"])
    expected = None if before is None else before.get("name", nxos.vlan_name(key))
    if (None if shown is None else shown["name"]) != expected or (shown and shown["status"] != "active"):
        raise nxos.unreadable("agreement between the running configuration and VLAN %s" % key)
    if observe_vlan(access, plan, pending_ports=pending_ports) != before:
        raise nxos.unreadable("VLAN %s with the check account" % key)
    plan["prechecks"].append("VLAN %s is %s in both accounts and has no ports or MAC entries" %
                             (key, "present" if shown else "absent"))


def port_neighbors(query, key, *, lldp_count=None, tagged=False):
    short = nxos.short_name(key)
    if lldp_count is None:
        lldp_count = nxos.lldp_rows(query(QUERY_LLDP)).count(short)
    cdp_count = nxos.cdp_rows(query("show cdp neighbors")).count(short)

    def normalize(name):
        return nxos.short_name(name.replace(" ", "")).casefold()

    return cisco_endpoint_neighbors.cisco_endpoints(
        query, key, lldp_count, cdp_count, normalize, trunk=tagged, nxos=True)


def port_prechecks(access, device, plan, snapshot_text, *, undo=False, pending_vlans=()):
    key, table = plan["key"], plan["table"]
    bounce = table == nxos.BOUNCE_TABLE
    if table not in ("interface", nxos.MEMBERSHIP_TABLE, nxos.BOUNCE_TABLE):
        return []
    host = current_host(Role.ADMIN)
    endpoint_neighbors, oneshot, port_guard = host.endpoint_neighbors, host.oneshot, host.port_guard
    if bounce and oneshot.port_protected("nxos", key, (device.audit_policy or {}).get("protected_ports", ())):
        raise Rejected(["port %s is protected by audit policy" % key], reason_codes=["port_protected"])
    status = nxos.status_row(access.query("show interface %s status" % key), key)
    if status is None:
        raise Rejected(["the switch does not report interface %s" % key], reason_codes=["port_usage_unreadable"])
    plan["prechecks"].append("interface %s now: status %s, VLAN %s" % (key, status["status"], status["vlan"]))
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    membership = table == nxos.MEMBERSHIP_TABLE
    impact = plan.get("endpoint_impact") == key
    trunk_change = membership and (before.get("mode") == "trunk" or after.get("mode") == "trunk")
    command = "show interface %s switchport" % key
    if membership:
        if status["vlan"] == "trunk" and before.get("mode") != "trunk":
            raise Rejected(["port %s is operationally a trunk" % key], reason_codes=["port_uplink"])
        for wanted in sorted(nxos.membership_vlans(before, after), key=int):
            if wanted not in pending_vlans and not nxos.vlan_exists(_read(access, "show vlan id %s" % wanted), wanted):
                raise Rejected(["VLAN %s does not exist on the switch" % wanted], reason_codes=["vlan_missing"])
        if nxos.membership_status(access.query(command), key) != nxos.MEMBERSHIP_DEFAULTS | before:
            raise nxos.unreadable("agreement between the running configuration and switchport state")
    if not nxos.disruptive(table, before, after):
        return []
    snapshot = nxos.load(snapshot_text, plan["firmware"]) if snapshot_text else None
    if bounce and (snapshot is None or key not in snapshot.interfaces):
        raise nxos.unreadable("running configuration of %s" % key)
    short = nxos.short_name(key)
    idle = status["status"] in ("notconnec", "notconnect", "disabled")
    operational_trunk = short in nxos.trunk_ports(access.query(QUERY_TRUNKS))
    if (operational_trunk and not bounce and not (trunk_change and idle)
            or trunk_change and not idle or status["vlan"] == "routed"):
        raise Rejected(["port %s is a trunk (show interface trunk); a trunk is treated as an uplink and is not "
                        "changed" % key], reason_codes=["port_uplink"])
    mac_types = nxos.mac_types(access.query("show mac address-table interface %s" % key))
    count = len(mac_types)
    if count and not impact and not bounce:
        raise Rejected(["port %s has learned MAC addresses; changing a port in use is refused" % key],
                       reason_codes=["port_learned_mac"])
    lldp_count = nxos.lldp_rows(access.query(QUERY_LLDP)).count(short)
    trunk = False
    voice_vlan = None
    endpoints = 0
    identities = []
    if bounce:
        mode = nxos.bounce_mode(snapshot, key)
        # port_guard: the port state from the running configuration and the MAC table read above (no new command);
        # bounce_mode refused a routed port, the plan a port-channel member
        port_guard.observe_port(lag=any(line.startswith("channel-group") for line in snapshot.interface_lines(key)),
                                routed=False, mac_count=count)
        if status["vlan"] != "trunk" and not status["vlan"].isdecimal():
            raise Rejected(["port %s does not report an access or trunk VLAN" % key], reason_codes=["port_uplink"])
        trunk = operational_trunk or status["vlan"] == "trunk" or mode == "trunk"
        voice = [line.removeprefix("switchport voice vlan ") for line in snapshot.interface_lines(key)
                 if line.startswith("switchport voice vlan ")]
        if voice:
            if len(voice) != 1 or not re.fullmatch(r"[0-9]{1,4}", voice[0]) or not 1 <= int(voice[0]) <= 4094:
                raise nxos.unreadable("voice VLAN of %s" % key)
            voice_vlan = str(int(voice[0]))
        tagged = trunk or voice_vlan is not None
        endpoints, identities = port_neighbors(access.query, key, lldp_count=lldp_count, tagged=tagged)
        endpoint_neighbors.guard_switch(plan, endpoints, identities, "port_uplink" if tagged else "port_lldp_neighbor",
                                        tagged=tagged)
        if tagged and endpoints != 1:
            raise Rejected(["tagged port %s requires exactly one confirmed endpoint" % key], reason_codes=["port_uplink"])
        if not endpoints and count and not impact:
            raise Rejected(["port %s has learned MAC addresses; changing a port in use is refused" % key],
                           reason_codes=["port_learned_mac"])
    elif lldp_count:
        raise Rejected(["port %s has an LLDP neighbor (uplink or managed device); the change is refused" % key],
                       reason_codes=["port_lldp_neighbor"])
    # A client may stay connected without sending traffic after its access VLAN changes.
    restoring_access_vlan = (undo and impact and membership and not trunk_change and not mac_types
                             and before.get("access-vlan") != after.get("access-vlan"))
    if not idle and (status["status"] != "connected" or (not trunk and not status["vlan"].isdigit())
                     or (not endpoints and mac_types != ["dynamic"] and not restoring_access_vlan)):
        raise Rejected(["port %s is up without one identifiable access endpoint" % key], reason_codes=["port_uplink"])
    if trunk_change and not impact:
        raise Rejected(["trunk or mode changes require endpoint_impact naming %s" % key],
                       reason_codes=["endpoint_impact_required"])
    if not bounce and short in nxos.cdp_ports(access.query("show cdp neighbors")):
        raise Rejected(["port %s has a CDP neighbor" % key], reason_codes=["port_cdp_neighbor"])
    if snapshot is not None:
        protected = set(device.protected.get("vlan", ()))
        if bounce:
            protected.update(str(vlan) for vlan in (device.audit_policy or {}).get("management_vlans", ()))
        svi = {match[1] for name in snapshot.interfaces if (match := nxos.SVI.fullmatch(name))
               and any(line.startswith(("ip address ", "ipv6 address ", "ip unnumbered "))
                       for line in snapshot.interface_lines(name))}
        vlans = {status["vlan"]}
        if membership:
            vlans = {vid for vid in protected | svi if any(
                vid == state.get("access-vlan", "1") if state.get("mode") != "trunk"
                else vid == state.get("native-vlan", "1") or int(vid) in nxos.trunk_vlans(state.get("allowed-vlans", "all"))
                for state in (before, after) if vid.isdecimal())}
        if trunk:
            try:
                shown = nxos.membership_status(access.query(command), key)
            except Rejected as exc:
                raise nxos.unreadable("trunk VLAN membership of %s" % key) from exc
            if shown["mode"] != "trunk":
                raise nxos.unreadable("agreement between the trunk and switchport state")
            allowed = nxos.trunk_vlans(shown["allowed-vlans"])
            vlans = {shown["native-vlan"]} | {vid for vid in protected | svi if vid.isdecimal() and int(vid) in allowed}
        if voice_vlan is not None:
            vlans.add(voice_vlan)
        if protected.intersection(vlans):
            raise Rejected(["port %s carries a protected VLAN" % key], reason_codes=["port_protected"])
        # admin_gate enforce: on a port with an identified access point, phone or station the exact management path
        # of the session (guard_facts below, port_guard rule g) decides instead of the coarse SVI check; the protected
        # (management) VLANs above stay, and a separate check address, which the sessions read on the switch do not
        # cover, keeps the coarse check; warn keeps the check of 1.0.18
        path_decides = (bounce and endpoints and port_guard.enforced(plan)
                        and port_guard.management_needed(identities, endpoints, tagged=tagged)
                        and (not device.check_address or device.check_address == device.address))
        if svi.intersection(vlans) and not path_decides:
            _require_oob_management(access, snapshot)
    if endpoints and not impact:
        raise Rejected(["port %s requires endpoint_impact naming the port" % key],
                       reason_codes=["endpoint_impact_required"])
    if impact:
        plan["port_impact"] = {"link": status["status"], "mode": "trunk" if trunk or status["vlan"] == "trunk" else "access",
                               "vlan": status["vlan"], "learned_macs": str(count)}
        endpoint_neighbors.bind(plan, identities)
        if endpoint_neighbors.approved_switch(plan):
            plan["port_impact"]["discovery_tagged"] = tagged
    if bounce and not endpoints and count <= 1 and port_guard.enforced(plan):
        # admin_gate enforce, a port without a discovery neighbor: the spanning-tree role and the management path
        # (port_guard rule c)
        guard_facts(access, snapshot, key)
    elif bounce and port_guard.enforced(plan) and port_guard.management_needed(identities, endpoints, tagged=tagged):
        # an identified access point, phone or station: the management path only (port_guard rule g)
        guard_facts(access, snapshot, key, stp=False)
    if bounce:
        state = interface_operational(access, key)
        if state["admin"] != "up" or state["link"] != ("up" if status["status"] == "connected" else "down"):
            raise nxos.unreadable("agreement between administrative and operational port state")
        plan["cycle_state"] = {"link": state["link"], "lldp": str(endpoints) if endpoints else "none",
                               "learned_macs": str(count)}
        plan["prechecks"].append("bounce holds the port down for %d seconds before restoring it" % HOLD_SECONDS)
    neighbor_note = "%d confirmed discovery endpoints" % endpoints if endpoints else "no LLDP neighbor"
    plan["prechecks"].append("port %s: %s learned MAC entries, %s" % (key, count, neighbor_note))
    return []


def _checked_read(access, command):
    reader = getattr(access, "check_query_status", None)
    return (0, access.check_query(command)) if reader is None else reader(command)


def _document(text, label):
    try:
        data = jsontext.parse(text.encode("utf-8"))
    except jsontext.JsonRefused:
        raise nxos.unreadable(label) from None
    if not isinstance(data, dict):
        raise nxos.unreadable(label)
    return data


def _rows(data, kind, *, optional=False):
    table = "TABLE_" + kind
    if optional and table not in data:
        return []
    wrapper = data.get(table)
    if not isinstance(wrapper, dict) or "ROW_" + kind not in wrapper:
        raise nxos.unreadable("NX-OS " + kind + " table")
    rows = wrapper["ROW_" + kind]
    rows = [rows] if isinstance(rows, dict) else rows
    if not isinstance(rows, list) or not rows or not all(isinstance(row, dict) for row in rows):
        raise nxos.unreadable("NX-OS " + kind + " rows")
    return rows


def _number(value, maximum):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,3}", value) and int(value) <= maximum


def _channel_summary(access):
    status, text = _checked_read(access, QUERY_CHANNELS)
    if status:
        raise nxos.unreadable("port-channel summary")
    # NX-OS 9.3(12) prints zero bytes with exit 0 when there are no port-channels.
    if not text.strip():
        return {}
    result, seen = {}, set()
    for row in _rows(_document(text, "port-channel summary"), "channel"):
        number = row.get("group")
        key = row.get("port-channel")
        if (not _number(number, 4096) or key != nxos.channel_key(number) or key in result
                or row.get("layer") not in ("S", "R") or row.get("status") not in ("D", "U", "M")
                or row.get("type") != "Eth" or row.get("prtcl") not in ("LACP", "NONE", "--", "none")):
            raise nxos.unreadable("port-channel summary row")
        members = {}
        for member in _rows(row, "member", optional=True):
            port, state = member.get("port"), member.get("port-status")
            if (not isinstance(port, str) or not nxos.ETHERNET.fullmatch(port) or port in seen
                    or state not in ("D", "P", "I", "H", "s", "r", "b", "p", "M", "w")):
                raise nxos.unreadable("port-channel summary member")
            members[port] = state
            seen.add(port)
        result[key] = {"group": number, "layer": row["layer"], "status": row["status"],
                       "protocol": row["prtcl"], "members": members}
    return result


def _vpc_summary(access):
    status, text = _checked_read(access, QUERY_VPC)
    if status:
        raise nxos.unreadable("vPC status")
    data = _document(text, "vPC status") if text.strip() else {}
    domain, count = data.get("vpc-domain-id"), data.get("num-of-vpcs")
    if not data or (domain in ("0", "Not configured", "not configured") and count in (None, "0")
                    and not {"TABLE_vpc", "TABLE_peerlink"}.intersection(data)):
        # The text form identifies an unconfigured domain even when the JSON has no tables or row counts.
        status, plain = _checked_read(access, "show vpc brief")
        if (status or not re.search(r"(?m)^vPC domain id[ \t]*:[ \t]*Not configured[ \t\r]*$", plain)
                or re.search(r"--More--|(?m:^[ \t]*[0-9]+[ \t]+Po[0-9]+)", plain)):
            raise nxos.unreadable("absence of a vPC domain")
        return {"domain": None, "assignments": {}, "peer_link": None, "healthy": False, "keepalive": None}
    # NX-OS 9.3(12) closes the peer-link and vPC tables with "vpc-end"; a domain without a peer-link and without vPC
    # rows (an unpaired domain, or a pair before its peer-link is assigned) has neither the tables nor "vpc-end"
    # (measured), so the end marker is required only when a table is present
    tables = {"TABLE_vpc", "TABLE_peerlink"}.intersection(data)
    if (not _number(domain, 1000)
            or not isinstance(count, str) or not re.fullmatch(r"[0-9]{1,4}", count)
            or not isinstance(data.get("vpc-peer-status"), str)
            or not isinstance(data.get("vpc-peer-keepalive-status"), str)
            or tables and "vpc-end" not in data):
        raise nxos.unreadable("vPC status summary")
    rows = _rows(data, "vpc", optional=True)
    links = _rows(data, "peerlink", optional=True)
    if int(count) != len(rows) or len(links) > 1:
        raise nxos.unreadable("vPC status row count")
    assignments = {}
    for row in rows:
        channel, number = row.get("vpc-ifindex"), row.get("vpc-id")
        if (not isinstance(channel, str) or not re.fullmatch(r"Po[1-9][0-9]{0,3}", channel)
                or not _number(channel[2:], 4096) or not _number(number, 4096) or channel in assignments
                or number in assignments.values() or row.get("vpc-port-state") not in ("0", "1")):
            raise nxos.unreadable("vPC interface row")
        assignments[channel] = number
    link = links[0] if links else {}
    peer_link = link.get("peerlink-ifindex")
    if link and (not isinstance(peer_link, str) or not re.fullmatch(r"Po[1-9][0-9]{0,3}", peer_link)
                 or not _number(peer_link[2:], 4096) or peer_link in assignments
                 or link.get("peer-link-port-state") not in ("0", "1")):
        raise nxos.unreadable("vPC peer-link row")
    healthy = (data["vpc-peer-status"] == "peer-ok" and data["vpc-peer-keepalive-status"] == "peer-alive"
               and data.get("vpc-peer-consistency") == "consistent" and link.get("peer-link-port-state") == "1")
    return {"domain": domain, "assignments": assignments,
            "peer_link": peer_link, "healthy": healthy, "keepalive": data["vpc-peer-keepalive-status"]}


def _keepalive(access):
    status, text = _checked_read(access, QUERY_KEEPALIVE)
    if status:
        raise nxos.unreadable("vPC peer-keepalive")
    data = _document(text, "vPC peer-keepalive")
    dest, vrf = data.get("vpc-keepalive-dest"), data.get("vpc-keepalive-vrf")
    if isinstance(dest, list) and dest and all(value == dest[0] for value in dest):
        dest = dest[0]
    try:
        if not (isinstance(dest, str) and isinstance(vrf, str) and nxos.VRF.fullmatch(vrf)):
            raise ValueError
        return {"destination": str(ipaddress.IPv4Address(dest)), "vrf": vrf}
    except ValueError:
        raise nxos.unreadable("vPC peer-keepalive endpoint and VRF") from None


def interface_operational(access, key):
    status, text = _checked_read(access, "show interface %s | json" % key)
    if status:
        raise nxos.unreadable("interface state")
    rows = _rows(_document(text, "interface state"), "interface")
    if len(rows) != 1 or rows[0].get("interface") != key:
        raise nxos.unreadable("interface identity")
    link, admin = rows[0].get("state"), rows[0].get("admin_state")
    if link not in ("up", "down") or admin not in ("up", "down") or (admin == "down" and link == "up"):
        raise nxos.unreadable("administrative and link state")
    return {"admin": admin, "link": link}


def _idle_channel(access, device, snapshot, channel, members, physical=None, *, channel_pending=False):
    ports = {channel, *members}
    if physical is not None:
        ports.add(physical)
    lldp = set()
    # A channel with no physical ports cannot have an LLDP neighbor when the device reports LLDP disabled.
    if members or physical is not None or nxos.feature_state(access.query(QUERY_FEATURE), "lldp") != "disabled":
        lldp = nxos.lldp_ports(access.query(QUERY_LLDP))
    cdp = nxos.cdp_ports(access.query("show cdp neighbors"))
    for port in sorted(ports):
        if port == channel and channel_pending:
            continue
        status = nxos.status_row(access.query("show interface %s status" % port), port)
        if status is None:
            raise nxos.unreadable("port-channel interface status")
        idle = status["status"] in ("notconnec", "notconnect", "disabled", "sfpAbsent")
        if not idle and not (port == channel and status["status"] == "noOperMem"):
            raise Rejected(["interface %s is not idle" % port], reason_codes=["port_lag_active"])
        short = nxos.short_name(port)
        if short in lldp or short in cdp or nxos.learned_macs(access.query("show mac address-table interface " + port)):
            raise Rejected(["interface %s has a neighbor or MAC entry" % port], reason_codes=["port_lag_active"])
    protected = set(device.protected.get("vlan", ()))
    svis = {match[1] for key in snapshot.interfaces if (match := nxos.SVI.fullmatch(key))
            and any(line.startswith(("ip address ", "ipv6 address ", "ip unnumbered "))
                    for line in snapshot.interface_lines(key))}
    for port in sorted(ports):
        mode = nxos.link_mode(snapshot, port)
        state = nxos.MEMBERSHIP_DEFAULTS | snapshot._entry(
            nxos.MEMBERSHIP_TABLE, port, snapshot.interfaces[port]).attributes
        carried = ({state["access-vlan"]} if mode == "access" else
                   {str(vlan) for vlan in nxos.trunk_vlans(state["allowed-vlans"])} | {state["native-vlan"]})
        if carried & protected:
            raise Rejected(["an affected interface carries a protected VLAN"], reason_codes=["port_protected"])
        if carried & svis:
            _require_oob_management(access, snapshot)
            svis.clear()


def link_prechecks(access, device, plan, snapshot, *, earlier=()):
    table, key = plan["table"], plan["key"]
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    feature = "lacp" if table == nxos.CHANNEL_MEMBER_TABLE else "vpc" if table in nxos.VPC_TABLES else None
    if feature is not None:
        state = nxos.feature_state(access.query("show feature | include " + feature), feature)
        if state == "disabled":
            raise Rejected(["feature %s is disabled" % feature], reason_codes=["nxos_link_feature_disabled"])
        if state != "enabled":
            raise nxos.unreadable(feature + " feature state")
    if table in nxos.VPC_TABLES:
        topology = _vpc_summary(access)
        roles = nxos.vpc_channels(snapshot)
        domains = nxos.link_entries(snapshot, nxos.VPC_DOMAIN_TABLE)
        if (set(domains) != ({topology["domain"]} if topology["domain"] else set())
                or {nxos.short_name(name): role[4:] for name, role in roles.items() if role != "vpc peer-link"}
                != topology["assignments"]
                or {nxos.short_name(name) for name, role in roles.items() if role == "vpc peer-link"}
                != ({topology["peer_link"]} if topology["peer_link"] else set())):
            raise nxos.unreadable("agreement between configured and operational vPC topology")
        if table == nxos.VPC_DOMAIN_TABLE:
            return
        if (not topology["domain"] or table == nxos.VPC_PORT_TABLE and after and not topology["healthy"]
                or table == nxos.VPC_PEER_LINK_TABLE and after and topology["keepalive"] != "peer-alive"):
            raise Rejected(["the vPC topology does not meet the prerequisites for this change"],
                           reason_codes=["nxos_vpc_dependency"])
    channel = nxos.channel_key((before or after)["group"]) if table == nxos.CHANNEL_MEMBER_TABLE else key
    summary = _channel_summary(access)
    row = summary.get(channel)
    members = nxos.channel_members(snapshot, channel)
    if table == nxos.CHANNEL_MEMBER_TABLE and any(key in item["members"] for name, item in summary.items()
                                                  if name != channel):
        raise nxos.unreadable("the Ethernet interface's port-channel")
    if table == nxos.CHANNEL_MEMBER_TABLE and row is None and not before and not members and any(
            step["table"] == nxos.CHANNEL_TABLE and step["key"] == channel and step["op"] == "create"
            for step in earlier):
        # The earlier step proved the channel absent. Check the physical member
        # now and check the created channel again immediately before the write.
        _idle_channel(access, device, snapshot, channel, members, key, channel_pending=True)
        return
    if (row is None) != (channel not in snapshot.interfaces):
        raise nxos.unreadable("agreement between configured and operational port-channel members")
    if row is None:
        return  # An absent port-channel has no interfaces to inspect.
    observed_members = set(row["members"])
    if observed_members != members:
        pending_detach = {step["key"] for step in earlier if step["table"] == nxos.CHANNEL_MEMBER_TABLE
                          and not step["predicted"]["after"] and step["predicted"]["before"]
                          and nxos.channel_key(step["predicted"]["before"]["group"]) == channel}
        if table != nxos.CHANNEL_TABLE or after is not None or observed_members != members | pending_detach:
            raise nxos.unreadable("agreement between configured and operational port-channel members")
        # An undo detaches the idle member before deleting the channel. The
        # currently attached member still needs all protections at preview.
        members = observed_members
    if row["status"] != "D" or row["layer"] != "S" or any(state != "D" for state in row["members"].values()):
        raise Rejected(["the affected port-channel is carrying traffic or has a non-idle member"],
                       reason_codes=["port_lag_active"])
    if table == nxos.CHANNEL_MEMBER_TABLE and before and row["protocol"] != "LACP":
        raise nxos.unreadable("port-channel LACP protocol")
    _idle_channel(access, device, snapshot, channel, members, key if table == nxos.CHANNEL_MEMBER_TABLE else None)


def _require_oob_management(access, snapshot):
    def uses_oob(read):
        peer = nxos.ssh_session_peer(read(QUERY_USERS))
        vrf = nxos.ssh_session_vrf(read(QUERY_SSH_SOCKETS % peer), peer)
        return vrf == "management" and nxos._interface_vrf(snapshot, "mgmt0") == vrf and not any(
            nxos._interface_vrf(snapshot, name) == vrf for name in snapshot.interfaces if nxos.SVI.fullmatch(name))

    if not access.with_interactive_reader(prompt_spec(snapshot.hostname), uses_oob):
        raise Rejected(["the port may carry a management SVI; an out-of-band SSH path could not be verified"],
                       reason_codes=["port_management_interface"])


class _PathUnreadable(Exception):
    pass


def _route_exits(read, address, vrf, seen=()):
    """(interface, address to resolve on it) of every best path to address; a recursive path is followed (at most
    four steps). An attached route resolves the address itself, any other route its next hop."""
    attached, hops = nxos.route_paths(read(QUERY_ROUTE % (address, vrf)), address, vrf)
    exits = []
    for hop, interface, _protocol in hops:
        if interface is None:
            if hop == address or hop in seen or len(seen) >= 4:
                raise _PathUnreadable("show ip route %s vrf %s: the recursive route does not resolve" % (hop, vrf))
            exits.extend(_route_exits(read, hop, vrf, seen + (address,)))
        else:
            exits.append((interface, address if attached else hop))
    return exits


def _management_path(read, key):
    """The management path of this Admin session for port_guard (the algorithm "management path" of the 1.0.19
    design): (ELSEWHERE or THIS_PORT, detail), or (None, detail naming the failed step). The peer and the VRF of
    the own SSH session (show users, show sockets), the best route to the peer in that VRF; an exit through mgmt0
    is out of band and needs no further read; an exit through an SVI resolves the next hop (the peer itself on an
    attached route) in the ARP table and its MAC address in the MAC address table of the VLAN; a routed exit is
    compared directly."""
    short = nxos.short_name(key)
    step = "show users"
    try:
        peer = nxos.unmap_ipv4(nxos.ssh_session_peer(read(QUERY_USERS)))
        step = "show sockets connection tcp foreign %s" % peer
        vrf = nxos.ssh_session_vrf(read(QUERY_SSH_SOCKETS % peer), peer)
        if peer.version != 4:
            raise _PathUnreadable("the session peer %s is not an IPv4 address" % peer)
        step = "show ip route %s vrf %s" % (peer, vrf)
        exits = _route_exits(read, peer, vrf)
        here, elsewhere = [], []
        for interface, target in exits:
            if interface == OUT_OF_BAND:
                elsewhere.append("the route leaves through mgmt0 (out of band)")
                continue
            svi = nxos.SVI.fullmatch(interface)
            if svi is None:
                if not re.fullmatch(r"(?:Eth|Ethernet)[0-9]+(?:/[0-9]+){1,2}|Po[0-9]+|port-channel[0-9]+", interface):
                    raise _PathUnreadable("%s: the route leaves through %s" % (step, interface))
                if nxos.short_name(interface) == short:
                    here.append("peer %s, the route leaves through %s" % (peer, key))
                else:
                    elsewhere.append("the route leaves through %s" % interface)
                continue
            vlan = svi[1]
            step = "show ip arp %s vrf %s" % (target, vrf)
            entry = nxos.arp_entry(read(QUERY_ARP % (target, vrf)), target)
            if entry is None or entry[1] != interface:
                raise _PathUnreadable("%s: no complete ARP entry of the next hop on %s" % (step, interface))
            mac = entry[0]
            step = "show mac address-table address %s vlan %s" % (mac, vlan)
            ports = nxos.mac_ports(read(QUERY_FDB % (mac, vlan)), mac, vlan)
            if not ports:
                raise _PathUnreadable("%s: the next hop %s is not learned on a port" % (step, target))
            for port in sorted(ports):
                if port == short:
                    here.append("peer %s, next hop %s %s learned on %s in VLAN %s" % (peer, target, mac, key, vlan))
                elif re.fullmatch(r"Eth[0-9]+(?:/[0-9]+){1,2}|Po[0-9]+", port):
                    elsewhere.append("next hop %s %s learned on %s in VLAN %s" % (target, mac, port, vlan))
                else:
                    raise _PathUnreadable("%s: the next hop is learned on %s" % (step, port))
    except _PathUnreadable as exc:
        return None, str(exc)
    except Rejected as exc:
        return None, "%s: %s" % (step, "; ".join(exc.reasons))
    except current_host(Role.ADMIN).access.AccessError as exc:
        # an error answer of the interactive session (spec.error) refuses only this step
        return None, "%s: %s" % (step, exc)
    port_guard = current_host(Role.ADMIN).port_guard
    if here:
        return port_guard.THIS_PORT, "; ".join(here)
    return port_guard.ELSEWHERE, "peer %s in VRF %s: %s" % (peer, vrf, "; ".join(dict.fromkeys(elsewhere)))


def guard_facts(access, snapshot, key, *, stp=True):
    """admin_gate enforce, a one-shot action: the management path of this Admin session (port_guard rule g) and, with
    stp (a port without a discovery neighbor, rule c), whether the port is a spanning-tree root port, in one
    interactive session of the write account (the own row of show users). Each failed step is reported to port_guard
    as a failed reading of that fact."""
    port_guard = current_host(Role.ADMIN).port_guard

    def inspect(read):
        if not stp:
            return None, _management_path(read, key)
        try:
            root = key in nxos.spanning_tree_root_ports(read(QUERY_STP_ROOT))
        except Rejected as exc:
            root = "show spanning-tree root: " + "; ".join(exc.reasons)
        except current_host(Role.ADMIN).access.AccessError as exc:
            root = "show spanning-tree root: %s" % exc
        return root, _management_path(read, key)

    try:
        root, (result, detail) = access.with_interactive_reader(prompt_spec(snapshot.hostname), inspect)
    except (current_host(Role.ADMIN).access.AccessError, TimeoutError) as exc:
        detail = "the interactive read failed (%s)" % ("timeout" if isinstance(exc, TimeoutError) else exc)
        if stp:
            port_guard.observe_port_unreadable("stp_root", detail)
        port_guard.observe_management(None, detail)
        return
    if isinstance(root, bool):
        port_guard.observe_port(stp_root=root)
    elif root is not None:
        port_guard.observe_port_unreadable("stp_root", root)
    port_guard.observe_management(result, detail)


def _protect_svi_ssh(access, snapshot, interface):
    block = snapshot.interfaces.get(interface)
    if block is None or nxos.l3_entry(snapshot, interface, block).attributes.get("admin-state") == "disabled":
        return
    networks = [(vrf or "default", network) for name, vrf, network in nxos.interface_networks(snapshot)
                if name == interface]
    configured = [line for line in snapshot.interface_lines(interface)
                  if line.startswith(("ip address ", "ipv6 address "))]
    if len(networks) != len(configured):
        raise nxos.unreadable("SVI subnets for the management SSH check")
    if not networks:
        return
    try:
        status = access.query("show interface " + _interface_command(interface))
    except current_host(Role.ADMIN).access.AccessError as exc:
        raise nxos.unreadable("SVI operational state") from exc
    if not nxos.svi_operational(status, interface):
        return
    def session_uses_svi(read):
        peer = nxos.ssh_session_peer(read(QUERY_USERS))
        source = nxos.unmap_ipv4(peer)
        matching_vrfs = {vrf for vrf, network in networks if source.version == network.version
                         and source in network}
        if not matching_vrfs:
            return False
        # The inventory host/port may be translated by DNAT. Read the switch's socket context.
        session_vrf = nxos.ssh_session_vrf(read(QUERY_SSH_SOCKETS % peer), peer)
        return session_vrf in matching_vrfs

    try:
        carries_session = access.with_interactive_reader(prompt_spec(snapshot.hostname), session_uses_svi)
    except current_host(Role.ADMIN).access.AccessError as exc:
        raise nxos.unreadable("current SSH session source or VRF") from exc
    if carries_session:
        raise Rejected(["SVI %s carries the Admin SSH session" % interface],
                       reason_codes=["port_management_interface"])


def state_prechecks(access, plan, snapshot_text):
    table, key = plan["table"], plan["key"]
    interface = key.split(":", 1)[0]
    if table in (nxos.L3_TABLE, nxos.RELAY_TABLE) and nxos.SVI.fullmatch(interface):
        _protect_svi_ssh(access, nxos.load(snapshot_text, plan["firmware"]), interface)
    if table == nxos.RELAY_TABLE:
        feature = nxos.feature_state(access.query("show feature | include ^dhcp"), "dhcp")
        if feature != "enabled" or {"no service dhcp", "no ip dhcp relay"}.intersection(
                nxos.load(snapshot_text, plan["firmware"]).lines):
            raise Rejected(["enable the DHCP feature and relay agent before managing relay addresses"],
                           reason_codes=["dhcp_feature_disabled"])
        # The check account must be able to read the relay table before installing a safeguard.
        if relay_readback(access, plan) != plan["predicted"]["before"]:
            raise nxos.unreadable("DHCP relay state before the change")
    elif table == nxos.L3_TABLE and nxos.ETHERNET.fullmatch(key):
        before, after = (plan["predicted"][side] for side in ("before", "after"))
        # any change of a physical port (mode, admin state, address, VRF) interrupts its traffic (nxos routing admin r3)
        if before != after:
            status = nxos.status_row(access.query("show interface %s status" % key), key)
            if status is None:
                raise nxos.unreadable("physical port status")
            if status["status"] not in ("notconnec", "notconnect", "disabled"):
                raise Rejected(["the physical port is in use"], reason_codes=["port_uplink"])
            if nxos.short_name(key) in nxos.trunk_ports(access.query(QUERY_TRUNKS)):
                raise Rejected(["the physical port is a trunk"], reason_codes=["port_uplink"])
            if nxos.learned_macs(access.query("show mac address-table interface %s" % key)):
                raise Rejected(["the physical port has learned MAC addresses"], reason_codes=["port_learned_mac"])
            if nxos.short_name(key) in nxos.lldp_ports(access.query(QUERY_LLDP)):
                raise Rejected(["the physical port has an LLDP neighbor"], reason_codes=["port_lldp_neighbor"])
    return []


def ports(access, table: str):
    return None


def batch_read_error(exc):
    if re.search(r"timed out|timeout", str(exc), re.IGNORECASE):
        return Rejected(["the NX-OS profile batch preflight read timed out"],
                        reason_codes=["nxos_l2_read_timeout"])
    return nxos.unreadable("profile batch preflight")


def batch_prechecks(access, device, plan, snapshot_text, earlier, *, undo=False):
    """Check current state, deferring only prerequisites supplied by an earlier verified step."""
    table, key = plan["table"], plan["key"]
    pending_vlans = {step["key"] for step in earlier if step["table"] == nxos.VLAN_TABLE and step["op"] == "create"}
    pending_ports = {nxos.short_name(step["key"]) for step in earlier
                     if step["table"] == nxos.MEMBERSHIP_TABLE
                     and key in ((step["predicted"]["before"] or {}).get("access-vlan"),
                                 (step["predicted"]["before"] or {}).get("native-vlan"))
                     and key not in ((step["predicted"]["after"] or {}).get("access-vlan"),
                                     (step["predicted"]["after"] or {}).get("native-vlan"))}
    pending_acls = {step["key"] for step in earlier if step["table"] == nxos.ACL_TABLE and step["op"] == "create"}
    interface = nxos.interface_target(table, key)
    try:
        existing = plan["predicted"]["before"] is not None or table == nxos.RELAY_TABLE
        if interface and existing and table != nxos.ACL_BINDING_TABLE:
            if nxos.ETHERNET.fullmatch(interface) or nxos.PORT_CHANNEL.fullmatch(interface):
                row = nxos.status_row(access.query(f"show interface {interface} status"), interface)
                if row is None:
                    raise nxos.unreadable("batch interface status")
                active = row["status"] == "connected"
                if not active and row["status"] not in ("notconnec", "notconnect", "disabled", "noOperMem"):
                    raise nxos.unreadable("batch interface status")
            else:
                status = access.query("show interface " + _interface_command(interface))
                if nxos.LOOPBACK.fullmatch(interface):
                    active = nxos.loopback_operational(status, interface)
                else:
                    active = nxos.svi_operational(status, interface)
            if active and plan.get("endpoint_impact") != key:
                raise Rejected(["the active interface %s requires endpoint_impact naming %s" % (interface, key)],
                               reason_codes=["endpoint_impact_required"])
        reasons = plan_prechecks(access, device, plan, snapshot_text, undo=undo,
                                 pending_vlans=pending_vlans, pending_ports=pending_ports, earlier=earlier)
        if reasons:
            raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])
        if table == nxos.ACL_BINDING_TABLE:
            observed = observe_acl(access, plan, pending_acls=pending_acls)
        elif table == nxos.VLAN_TABLE:
            observed = observe_vlan(access, plan, pending_ports=pending_ports)
        else:
            observed = observe(access, plan)
    except current_host(Role.ADMIN).access.AccessError as exc:
        raise batch_read_error(exc) from None
    engine = current_host(Role.ADMIN).engine
    if engine.observed_state(plan, observed) != engine.check_view(plan, plan["predicted"]["before"]):
        raise nxos.unreadable("agreement between the check account and the planned starting state")


# ---- the safeguard objects on the switch ----

KINDS = ("checkpoint", "job", "schedule")
ROLLED_BACK = "Rollback completed successfully."
DEVICE_TIME = re.compile(r"^!Time: [A-Z][a-z]{2} ([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4})$",
                         re.MULTILINE)


def schedule(text: str, label: str):
    """The schedule L of show scheduler schedule name L: its time, whether it ran and the status of its job, or
    None when the switch does not know it ("Error: entry not found")."""
    if "entry not found" in text:
        return None
    names = SCHEDULE_NAME.findall(text)
    when = RUN_ONCE.search(text)
    last = LAST_EXECUTION.search(text)
    if names != [label] or when is None or last is None or when.group(1) not in MONTHS:
        raise Rejected(["the answer about scheduler schedule %s is not recognised" % label],
                       reason_codes=[ANSWER_UNREADABLE])
    month, day, hour, minute, second, year = when.groups()
    status = None
    for line in text.replace("\r", "").split("\n"):
        words = line.split()
        if words[:1] == [label] and len(words) >= 2:
            status = " ".join(words[1:])
    count = EXECUTION_COUNT.search(text)
    executed = last.group(1) != "Yet to be executed" or (count is not None and int(count.group(1)) > 0)
    return {"time": datetime.datetime(int(year), MONTHS.index(month) + 1, int(day), int(hour), int(minute),
                                      int(second)),
            "executed": executed, "status": status}


def _schedule(access, label):
    return schedule(_read(access, "show scheduler schedule name %s" % label), label)


def checkpoints(text: str) -> list:
    return CHECKPOINT_ROW.findall(text.replace("\r", ""))


def device_time(text: str):
    """The device time at which the switch answered a show running-config ("!Time: Mon Nov 16 01:10:16 2026"), or None
    when it is not recognised."""
    found = DEVICE_TIME.findall(text)
    if len(found) != 1 or found[0][0] not in MONTHS:
        return None
    month, day, hour, minute, second, year = found[0]
    return datetime.datetime(int(year), MONTHS.index(month) + 1, int(day), int(hour), int(minute), int(second))


def files(text: str) -> list:
    return FILE_ROW.findall(text.replace("\r", ""))


def _files(access) -> list:
    """The bootflash files. Only a listing with its closing summary counts; the kept session has no exit status."""
    text = access.query(QUERY_FILES)
    if FILES_END not in text:
        raise nxos.unreadable("complete list of bootflash files")
    return files(text)


def scheduled(access) -> tuple:
    """(lines that open a scheduler job or schedule, device time of the answer). The scheduler section is read in a
    fraction of the time of the whole running configuration; an answer that is not that section (the switch does not
    know the command without `feature scheduler`) is replaced by the whole configuration."""
    text = _read(access, QUERY_SCHEDULER).replace("\r", "")
    lines = [line.rstrip() for line in text.split("\n") if line.strip()]
    if (lines[:1] != ["!Command: " + QUERY_SCHEDULER] or "feature scheduler" not in lines
            or nxos.firmware_of(text) is None):
        text = access.query(QUERY_RUNNING).replace("\r", "")
        lines = [block.header for block in nxos.load(text, None).blocks]
    return [line for line in lines if nxos.SCHEDULER_BLOCK.match(line)], device_time(text)


def _named(label, blocks, names) -> dict:
    return {
        "checkpoint": "%s.chk" % label in names,
        "job": "scheduler job name %s" % label in blocks,
        "schedule": "scheduler schedule name %s" % label in blocks,
    }


def objects(access, record) -> dict:
    """Which objects named L exist: scheduler job and schedule and checkpoint file.
    The name alone never proves that an object is the own one (see _own)."""
    return _named(safeguard_label(record["change_id"]), scheduled(access)[0], _files(access))


def leftovers(access) -> list:
    """Safeguards of earlier operations; until 1.0.27 the checkpoint of a safeguard was a named one."""
    names = {nxos.SCHEDULER_BLOCK.match(line).group(1) for line in scheduled(access)[0]}
    found = {"scheduler %s" % name for name in names if name.startswith(nxos.SAFEGUARD_PREFIX)}
    found |= {"checkpoint %s" % name for name in checkpoints(access.query(QUERY_CHECKPOINTS))
              if name.startswith(nxos.SAFEGUARD_PREFIX)}
    found |= {"bootflash:%s" % name for name in _files(access)
              if name.startswith(nxos.SAFEGUARD_PREFIX)}
    return sorted(found)


def minutes(seconds: int) -> int:
    """M of `time start +M`: the real delay is in (M-1, M] minutes, so M-1 whole minutes cover safeguard_seconds."""
    return -(-int(seconds) // 60) + 1


def timer_seconds(device) -> float:
    """How long the job protects the change on the monotonic clock of Admin, counted from the moment before the
    installation started: `time start +M` runs at the next whole minute plus M-1 minutes after the device took the
    line, so at least M-1 minutes later, less the drift allowance of the device clock. execute.py takes the shorter
    of this and the lead the device itself reported (safeguard.lead_seconds)."""
    return (minutes(device.safeguard_seconds) - 1) * 60 * (1 - DRIFT_FRACTION)


def install_lines(label: str, seconds: int) -> list:
    return [
        "configure terminal",
        "scheduler job name %s" % label,
        rollback_line(label),
        "exit",
        "scheduler schedule name %s" % label,
        "job name %s" % label,
        "time start +%d" % minutes(seconds),
        "end",
        "checkpoint file %s" % checkpoint_file(label),
    ]


# what an accepted line of install_lines (1-based) proves the own session did: (object now own, phase). An object
# is the own one only when the line that creates it was answered without an error in the own session, right after
# the name was read free of every object; the name derived from the change ID alone is never enough.
INSTALL_EFFECTS = {
    2: ("job", "job created"),
    5: ("schedule", "schedule created"),
    7: (None, "armed before its checkpoint exists"),
    9: ("checkpoint", "installed"),
}


def _own(record) -> dict:
    own = (record.get("safeguard") or {}).get("own")
    return {kind: isinstance(own, dict) and own.get(kind) is True for kind in KINDS}


def install_safeguard(access, record, plan, device, spec, journal=None) -> list:
    """Install the safeguard and note, line by line, which objects the own session created.

    The name must be free of every object right before (a foreign object of the same name is left alone and the
    installation is not started). Each accepted creating line marks its object as own in record["safeguard"]["own"]
    and the journal saves it at once, so an interrupted installation is recognised by recover (its phase) and only
    own objects are ever removed. Verified afterwards: all three objects, an empty rollback patch (the checkpoint holds
    the job and the schedule), a pending schedule and its lead: the schedule time less the time at which the switch
    answered the name check, both on the device clock (the device clock itself is never compared with Admin's)."""
    label = safeguard_label(record["change_id"])
    item = record["safeguard"]
    item["minutes"] = minutes(device.safeguard_seconds)
    item["own"] = {kind: False for kind in KINDS}
    item["phase"] = "name check"
    note = journal if journal is not None else (lambda: None)
    blocks, asked = scheduled(access)
    found = _named(label, blocks, _files(access))
    if any(found.values()):
        return ["objects named %s exist before the installation (%s); they are not the own ones and are left alone"
                % (label, ", ".join(kind for kind in KINDS if found[kind]))]
    item["phase"] = "installing"
    note()

    def answered(number, _answer):
        effect = INSTALL_EFFECTS.get(number)
        if effect is None:
            return
        kind, phase = effect
        if kind is not None:
            item["own"][kind] = True
        item["phase"] = phase
        note()

    access.line_answered = answered
    try:
        access.apply(install_lines(label, device.safeguard_seconds), spec)
    finally:
        access.line_answered = None
    problems = []
    blocks, installed = scheduled(access)
    found = _named(label, blocks, _files(access))
    missing = sorted(name for name, present in found.items() if not present)
    if missing:
        problems.append("safeguard objects are missing: %s" % ", ".join(missing))
    if "Rollback Patch is Empty" not in access.query("show diff rollback-patch running-config file %s"
                                                     % checkpoint_file(label)):
        problems.append("the safeguard checkpoint does not hold the scheduler job and schedule")
    pending = _schedule(access, label)
    if pending is None or pending["executed"]:
        problems.append("the safeguard schedule is missing or has already run")
        return problems
    if asked is None or installed is None:
        problems.append("the device time of the scheduler configuration is not readable")
        return problems
    lead = (pending["time"] - installed).total_seconds()
    # time start +M was taken before the switch answered this read, so the schedule runs at most M minutes and,
    # as measured, more than M-1 minutes less the few seconds of the installation after it
    if not (item["minutes"] - 2) * 60 < lead <= item["minutes"] * 60:
        problems.append("the safeguard schedule runs %d s after its installation, not as time start +%d gives"
                        % (lead, item["minutes"]))
    item["device_time"] = pending["time"].strftime("%Y-%m-%d %H:%M:%S")
    # Admin counts the timer from before the name check, so the lead counts from the answer to it
    item["lead_seconds"] = max(0.0, ((pending["time"] - asked).total_seconds() - 1) * (1 - DRIFT_FRACTION))
    return problems


def _refused_in_progress(exc) -> bool:
    return IN_PROGRESS in str(exc)


def _cleanup(access, record, spec) -> list:
    """Remove the own objects only: the schedule and the job in one session (a pending schedule first, so the job can no
    longer start; after the run the job first, again while the switch answers "schedule in progress"), then, when the
    switch shows neither a job nor a schedule of the name, the file. Returns the scheduler lines read last."""
    label = safeguard_label(record["change_id"])
    own = _own(record)
    waited = 0
    while True:
        blocks, _when = scheduled(access)
        found = _named(label, blocks, _files(access))
        item = _schedule(access, label) if found["schedule"] else None
        order = ("job", "schedule") if item is not None and item["executed"] else ("schedule", "job")
        lines = ["no scheduler %s name %s" % (kind, label) for kind in order if found[kind] and own[kind]]
        if not lines:
            break
        try:
            access.apply(["configure terminal", *lines, "end"], spec)
        except Exception as exc:
            if not _refused_in_progress(exc) or waited >= CLEANUP_LIMIT_SECONDS:
                raise
            PAUSE(CLEANUP_PAUSE_SECONDS)
            waited += CLEANUP_PAUSE_SECONDS
            continue
        blocks, _when = scheduled(access)
        found.update((kind, "scheduler %s name %s" % (kind, label) in blocks) for kind in order)
        break
    if found["job"] or found["schedule"]:
        return blocks
    if found["checkpoint"] and own["checkpoint"]:
        access.apply(["delete %s no-prompt" % checkpoint_file(label)], spec)
    return blocks


def remove_safeguard(access, record, spec) -> bool:
    try:
        blocks = _cleanup(access, record, spec)
        found = _named(safeguard_label(record["change_id"]), blocks, _files(access))
    except Exception:
        return safeguard_absent(access, record)
    own = _own(record)
    return not any(found[kind] and own[kind] for kind in KINDS)


def _remaining(access, record) -> list:
    found = objects(access, record)
    return [kind for kind in KINDS if found[kind]]


def manual_cleanup(label: str, remaining) -> str:
    return ("left on the switch: %s named %s. Check by hand that they are not someone else's, then: configure "
            "terminal / no scheduler schedule name %s / no scheduler job name %s / end / delete %s no-prompt / copy "
            "running-config startup-config. A job that still answers 'schedule in progress' "
            "after its run is removed only by 'no feature scheduler', which creates a system checkpoint and evicts "
            "the oldest one (decision of the switch administrator); enable the feature again afterwards"
            % (", ".join(remaining), label, label, label, checkpoint_file(label)))


def discard_installation(access, record, spec) -> tuple:
    """Remove the safeguard of a change that was never sent: an unverified or interrupted installation, in any
    phase. Only the objects the own session proved it created are removed, a pending schedule first. A job that ran
    before its checkpoint file existed failed without a change (measured) and is removed too; a failed removal is
    left to the manual procedure. (True, short detail) when none of the name is left;
    else (False, short detail) and the manual procedure in record["safeguard"]["manual_cleanup"] (the journal; the
    audit log takes only short details)."""
    label = safeguard_label(record["change_id"])
    item = record.setdefault("safeguard", {})
    phase = item.get("phase")
    try:
        _cleanup(access, record, spec)
    except Exception:
        pass
    try:
        remaining = _remaining(access, record)
    except Exception as exc:
        item["manual_cleanup"] = manual_cleanup(label, list(KINDS))
        return False, "the state of the safeguard is not readable (%s); see safeguard.manual_cleanup" % (
            type(exc).__name__)
    if not remaining:
        return True, "installation phase %s; no object of the safeguard is left" % phase
    item["manual_cleanup"] = manual_cleanup(label, remaining)
    return False, "installation phase %s; left: %s; see safeguard.manual_cleanup" % (phase, ", ".join(remaining))


def remove_remaining(access, record, spec) -> bool:
    return discard_installation(access, record, spec)[0]


def safeguard_absent(access, record) -> bool:
    """No own object of the safeguard is left (an object of the name that the own session did not create is not the
    safeguard of this operation)."""
    try:
        found = objects(access, record)
    except Exception:
        return False
    own = _own(record)
    return not any(found[kind] and own[kind] for kind in KINDS)


def safeguard_disarmed(access, record) -> bool:
    """The job can no longer run: its schedule is gone (job or checkpoint may remain)."""
    try:
        return _schedule(access, safeguard_label(record["change_id"])) is None
    except Exception:
        return False


def job_ran(access, label, when) -> bool:
    """The scheduler logfile holds the output of job L, or the rollback log names the checkpoint file of L with an end
    time (while the rollback runs, it names the file without one) and a start not before the time of the job: the
    immediate return rolls back to the same file."""
    if re.search(r"^Job Name\s*:\s*%s\s" % re.escape(label), access.query(QUERY_SCHEDULER_LOG), re.MULTILINE):
        return True
    log = _read(access, QUERY_ROLLBACK_EXEC)
    started = ROLLBACK_START.search(log)
    if (re.search(r"^Checkpoint file name\s*:\s*/?%s\.chk\s*$" % re.escape(label), log, re.MULTILINE) is None
            or "End Time UTC" not in log or started is None or started[5] not in MONTHS):
        return False
    hour, minute, second, day, month, year = started.groups()
    return datetime.datetime(int(year), MONTHS.index(month) + 1, int(day), int(hour), int(minute), int(second)) >= when


def safeguard_fired(access, record) -> bool:
    """The job can no longer change the configuration: its schedule is gone (removed by someone; the job never ran)
    or it ran to its end (the schedule reports an execution, no rollback is running, and the scheduler logfile or
    the rollback log shows the rollback to checkpoint L). Decided by reading the scheduler, never by the device
    clock; whether the configuration returned decides the snapshot. Unreadable is not ended: execute.py keeps asking
    until its wait limit on the monotonic clock of Admin."""
    label = safeguard_label(record["change_id"])
    try:
        item = _schedule(access, label)
        if item is None:
            return True
        if not item["executed"] or rollback_running(_read(access, QUERY_ROLLBACK_VERIFY)):
            return False
        return job_ran(access, label, item["time"])
    except Exception:
        return False


def revert_now(access, record, spec) -> bool:
    """Return the change at once: the rollback of the job to the own checkpoint file (it holds the job and the
    schedule, so the rollback never deletes them). Sent while the job is pending (execute.py sends it only with
    REVERT_NOW_SECONDS of the own timer left) and after the job ran to its end (a line written late or a change of
    someone else after the timed return); never while a rollback is running. True when the switch reported success."""
    label = safeguard_label(record["change_id"])
    if not _own(record)["checkpoint"]:
        return False
    item = _schedule(access, label)
    if "%s.chk" % label not in _files(access):
        return False
    if rollback_running(_read(access, QUERY_ROLLBACK_VERIFY)):
        return False
    if item is not None and item["executed"] and not job_ran(access, label, item["time"]):
        return False
    access.apply([rollback_line(label)], spec)
    return any(ROLLED_BACK in answer for answer in access.last_answers)


def before_write(access, record, left, device):
    """None when the change may be written: the own schedule is still pending (read now) and, on the monotonic
    clock of Admin, enough of the timer is left for the write, the readback and the confirmation margin; else the
    reason (nothing is written then). The enrollment self-test is never confirmed: it needs the time of the write."""
    needed = WRITE_BUDGET_SECONDS + (LINE_MARGIN_SECONDS if record.get("kind") == "enrollment"
                                     else READBACK_BUDGET_SECONDS + device.confirm_margin_seconds)
    if left < needed:
        return "%d s of the safeguard left, %d s needed to write, read back and confirm" % (max(left, 0), needed)
    if not all(_own(record).values()):
        return "the safeguard is not proven the own one"
    try:
        item = _schedule(access, safeguard_label(record["change_id"]))
    except Exception as exc:
        return "the scheduler schedule is not readable (%s)" % type(exc).__name__
    if item is None or item["executed"]:
        return "the own scheduler job is no longer pending"
    return None


def line_allowed(left) -> bool:
    return left >= LINE_MARGIN_SECONDS


def persist(access, spec) -> bool:
    access.apply(["copy running-config startup-config"], spec)
    if access.query(QUERY_DIFF).strip():
        raise Rejected(["the running configuration still differs from the startup configuration after the save"],
                       reason_codes=[DEVICE_STATE_CHANGED])
    return True




SAVE_DIFF_HEADERS = ("*** Startup-config", "--- Running-config")
SAVE_DIFF_SEPARATOR = "***************"
SAVE_OLD_RANGE = re.compile(r"\*\*\* (\d+)(?:,(\d+))? \*\*\*\*")
SAVE_NEW_RANGE = re.compile(r"--- (\d+)(?:,(\d+))? ----")


# Every diff row is published as the device printed it; only the values of the secret classes are masked by the
# shared Cisco dialect rules (netops_core.disclosure.secret_syntax_indented, docs/security/secret-classes.md),
# together with the login secrets of the session. The state names its public form (SNAPSHOT_INPUT of the EOS save,
# redacted-v2).
def _public_save_row(line, secrets, masker=None):
    masker = cisco.Masker("nxos", secrets) if masker is None else masker
    return line[:2] + masker.command(line[2:])[0]


def _save_diff_unreadable():
    return Rejected(["NX-OS did not return a complete running/startup diff"],
                    reason_codes=["nxos_save_diff_unreadable"])


def _range_count(pattern, line):
    match = pattern.fullmatch(line)
    if not match:
        raise _save_diff_unreadable()
    start = int(match[1])
    end = int(match[2] or match[1])
    if end < start or (start == 0 and match[2] is not None):
        raise _save_diff_unreadable()
    return end - start + 1 if start else 0


def parse_save_diff(text, *, secrets=()):
    """Validate NX-OS context diff hunks before publishing their redacted lines."""
    normalized = text.replace("\r\n", "\n").strip("\n")
    digest = hashlib.sha256(normalized.encode()).hexdigest()
    if not normalized:
        return {"diff_sha256": digest, "diff": [], "snapshot_input": current_host(Role.ADMIN).save.SNAPSHOT_INPUT}
    header, *hunks = normalized.split("\n" + SAVE_DIFF_SEPARATOR + "\n")
    if tuple(header.split("\n")) != SAVE_DIFF_HEADERS or not hunks or re.search(
            r"[\x00-\x08\x0b-\x1f\x7f\ufffd]", normalized):
        raise _save_diff_unreadable()
    public = list(SAVE_DIFF_HEADERS)
    masker = cisco.Masker("nxos", secrets)
    for hunk in hunks:
        lines = hunk.split("\n")
        new_index = next((index for index, line in enumerate(lines[1:], 1) if SAVE_NEW_RANGE.fullmatch(line)), None)
        if new_index is None:
            raise _save_diff_unreadable()
        old_size = _range_count(SAVE_OLD_RANGE, lines[0])
        new_size = _range_count(SAVE_NEW_RANGE, lines[new_index])
        before, after = lines[1:new_index], lines[new_index + 1:]
        _validate_save_hunk(before, after, old_size, new_size)
        public.extend((SAVE_DIFF_SEPARATOR, lines[0], *(_public_save_row(line, secrets, masker) for line in before),
                       lines[new_index], *(_public_save_row(line, secrets, masker) for line in after)))
    return {"diff_sha256": digest, "diff": public, "snapshot_input": current_host(Role.ADMIN).save.SNAPSHOT_INPUT}


def _validate_save_hunk(before, after, old_size, new_size):
    old_prefixes = ("  ", "- ", "! ") if after else ("  ", "- ")
    new_prefixes = ("  ", "+ ", "! ") if before else ("  ", "+ ")
    if (any(not line.startswith(old_prefixes) for line in before)
            or any(not line.startswith(new_prefixes) for line in after)):
        raise _save_diff_unreadable()
    old_context = [line for line in before if line.startswith("  ")]
    new_context = [line for line in after if line.startswith("  ")]
    # An insertion-only hunk omits the old body. A deletion-only hunk omits the new body.
    # The matching context in the populated body still accounts for the omitted range.
    if (old_size != len(before or new_context) or new_size != len(after or old_context)
            or (before and after and old_context != new_context)
            or len(old_context) + len(new_context) == len(before) + len(after)):
        raise _save_diff_unreadable()


def read_save_diff(access):
    try:
        status, text = access.query_status(QUERY_DIFF)
    except current_host(Role.ADMIN).access.AccessError as exc:
        raise service_read_error(exc, saving=True) from None
    if status != 0:
        raise _save_diff_unreadable()
    credentials = (getattr(access, "credential", None), getattr(access, "check_credential", None))
    secrets = tuple(item.use() for item in credentials if getattr(item, "kind", None) == "password")
    return parse_save_diff(text, secrets=secrets)


ROUTE4_ROW = re.compile(r"^\s*(\S+), configured nh: (\S+)")
ROUTE6_ROW = re.compile(r"^\s*(\S+) -> (\S+), preference: ([0-9]+)\s*$")
INTERFACE4 = re.compile(r"^\s+Internet Address is (\S+)", re.MULTILINE)
INTERFACE6 = re.compile(r"^\s+([0-9A-Fa-f:]+/[0-9]{1,3}) +\[[A-Z]+\]\s*$", re.MULTILINE)


def route_readback(text, key):
    vrf, network = nxos.route_key(key)
    vrf = vrf or "default"
    heading = ('Static-route for VRF "%s"' if network.version == 4 else
               'IPv6 Configured Static Routes for VRF "%s"') % vrf
    if (not any(line.startswith(heading + "(") for line in text.splitlines())
            or (network.version == 4 and "IPv4 Unicast Static Routes:" not in text.splitlines())):
        raise nxos.unreadable("static route table")
    pattern = ROUTE4_ROW if network.version == 4 else ROUTE6_ROW
    found = []
    for line in text.splitlines():
        row = pattern.match(line)
        if row is not None and row[1] == str(network):
            try:
                hop = ipaddress.ip_interface(row[2])
                if hop.version != network.version or hop.network.prefixlen != hop.max_prefixlen:
                    raise ValueError
                found.append({"next-hop": str(hop.ip), **({"distance": row[3]} if network.version == 6 else {})})
            except ValueError:
                raise nxos.unreadable("static route next hop") from None
        elif line.lstrip().startswith(str(network) + (" " if network.version == 6 else ",")):
            raise nxos.unreadable("static route row")
    if len(found) > 1:
        raise nxos.unreadable("single-next-hop static route")
    return found[0] if found else None


def relay_state(text, key):
    rows = [line.split() for line in text.splitlines() if line.strip()]
    if (len(rows) < 2 or rows[0] != ["Interface", "Relay", "Address", "VRF", "Name"]
            or len(rows[1]) != 3 or any(set(word) != {"-"} for word in rows[1])):
        raise nxos.unreadable("DHCP relay address table")
    entries = {}
    for row in rows[2:]:
        if (len(row) not in (2, 3) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9./-]*", row[0])
                or (len(row) == 3 and not nxos.VRF.fullmatch(row[2]))):
            raise nxos.unreadable("DHCP relay address row")
        try:
            entry = row[0] + ":" + str(ipaddress.IPv4Address(row[1]))
        except ValueError:
            raise nxos.unreadable("DHCP relay IPv4 address") from None
        if entry in entries:
            raise nxos.unreadable("duplicate DHCP relay address row")
        entries[entry] = {"vrf": row[2]} if len(row) == 3 else {}
    return entries.get(key)


def relay_config_state(text, key, firmware):
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    required = {"feature dhcp", "service dhcp", "ip dhcp relay"}
    if (not lines or lines[0] != "!Command: show running-config dhcp" or nxos.firmware_of(text) != firmware
            or not required.issubset(lines)
            or any("--More--" in line or nxos.cli_error("\n" + line) for line in lines)):
        raise nxos.unreadable("DHCP running configuration")
    interface, server = key.split(":")
    found = []
    in_interface = False
    for line in lines:
        if not line.startswith(" "):
            in_interface = line == "interface " + interface
        elif in_interface and line.lstrip().startswith("ip dhcp relay address"):
            match = nxos.RELAY.fullmatch(line.strip())
            if match is None or (match[2] is not None and not nxos.VRF.fullmatch(match[2])):
                raise nxos.unreadable("configured DHCP relay address row")
            try:
                address = str(ipaddress.IPv4Address(match[1]))
            except ValueError:
                raise nxos.unreadable("configured DHCP relay IPv4 address") from None
            if address == server:
                found.append({"vrf": match[2]} if match[2] is not None else {})
    if len(found) > 1:
        raise nxos.unreadable("duplicate configured DHCP relay address")
    return found[0] if found else None


def relay_readback(access, plan):
    key = plan["key"]
    try:
        operational = relay_state(access.check_query("show ip dhcp relay address"), key)
        configured = relay_config_state(access.query("show running-config dhcp"), key, plan["firmware"])
    except current_host(Role.ADMIN).access.AccessError:
        raise nxos.unreadable("DHCP relay readback") from None
    if operational != configured:
        raise nxos.unreadable("agreement between DHCP relay table and running configuration")
    return operational


def _configured_state(access, plan):
    snapshot = nxos.load(access.snapshot(), plan["firmware"])
    entry = snapshot.entries(plan["table"]).get(plan["key"])
    if entry is None:
        return None
    if entry.unsupported:
        raise nxos.unreadable("configured state")
    return dict(entry.attributes)




SERVICE_COMMANDS = {
    nxos.NTP_SERVER: "show ntp peers",
    nxos.NTP_SOURCE: "show ntp source-interface",
    nxos.SYSLOG_SERVER: "show logging server",
    nxos.SYSLOG_SOURCE: "show logging source-interface",
    nxos.DNS_SERVER: "show hosts",
    nxos.DNS_DOMAIN: "show hosts",
}
LOG_LEVELS = ("emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational", "debugging")


def _service_unreadable():
    return Rejected(["NX-OS service readback is incomplete or inconsistent"],
                    reason_codes=["nxos_service_readback_unreadable"])


def service_read_error(exc, *, saving=False):
    if re.search(r"timed out|timeout|did not finish within", str(exc), re.IGNORECASE):
        if saving:
            return Rejected(["the NX-OS save preflight read timed out"], reason_codes=["nxos_save_read_timeout"])
        return Rejected(["the NX-OS service read timed out"], reason_codes=["nxos_service_read_timeout"])
    return _save_diff_unreadable() if saving else _service_unreadable()


def _ntp_servers(text):
    if not text.strip():
        return set()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if (len(lines) < 4 or not re.fullmatch("-+", lines[0]) or not re.fullmatch("-+", lines[2])
            or lines[1].split() != ["Peer", "IP", "Address", "Serv/Peer"]):
        raise _service_unreadable()
    servers = set()
    for line in lines[3:]:
        match = re.fullmatch(r"(\S+)\s+(Server|Peer)(?:\s+\((?:configured|dynamic)\))?", line)
        if not match:
            raise _service_unreadable()
        address = nxos.service_address(match[1])
        if address and match[2] == "Server":
            servers.add(address)
    return servers


def _logging_servers(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) == 1 and re.fullmatch(r"Logging server:\s+disabled", lines[0]):
        return {}
    if not lines or not re.fullmatch(r"Logging server:\s+enabled", lines[0]):
        raise _service_unreadable()
    state, result = None, {}
    expected = {"severity", "facility", "VRF", "port"}
    for line in lines[1:]:
        heading = re.fullmatch(r"\{([A-Za-z0-9.:-]+)\}", line)
        if heading:
            host = nxos.service_address(heading[1]) or heading[1]
            if (state is not None and set(state) != expected) or host in result:
                raise _service_unreadable()
            state = result[host] = {}
        elif line != "This server is temporarily unreachable":
            field = re.fullmatch(r"server (severity|facility|VRF|port):\s+(\S+)", line)
            if not field or state is None or field[1] in state:
                raise _service_unreadable()
            state[field[1]] = field[2]
    if state is None or set(state) != expected:
        raise _service_unreadable()
    return result


def _source_interface(table, text):
    line = text.strip()
    if table == nxos.NTP_SOURCE:
        if line == "No Source interface configured":
            return {}
        source = re.fullmatch(r"Source interface\s+(\S+)", line)
    else:
        if re.fullmatch(r"Logging source-interface\s*:\s*disabled", line):
            return {}
        source = re.fullmatch(r"Logging source-interface\s*:\s*enabled \(Interface: (\S+)\)", line)
    if not source or not nxos.SERVICE_INTERFACE.fullmatch(source[1]):
        raise _service_unreadable()
    return {"source-interface": source[1]}


def _dns_hosts(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or not re.fullmatch(r"DNS lookup (?:enabled|disabled)", lines[0]):
        raise _service_unreadable()
    domains, addresses = {}, {}
    context, route, saw_config = "default", None, False
    for line in lines[1:]:
        if re.fullmatch(r"Host\s+Address", line):
            if saw_config:
                return domains, addresses
            break
        vrf = re.fullmatch(r"Vrf Name: (\S+)(?:\s+Default domain is (\S+))?", line)
        other = re.fullmatch(r"(\S+)\s+(\S+)\s+(name-server\(s\)|domain-name)\s+(.+)", line)
        if vrf:
            context, route = vrf[1], None
            if vrf[2]:
                domains[context] = {"domain": vrf[2]}
        elif other:
            saw_config = True
            context, route = other[1], other[2]
            if other[3] == "domain-name":
                domains[context] = {"domain": other[4], "vrf": route}
            else:
                _dns_host_addresses(addresses, context, route, other[4])
        elif line.startswith("Name servers are"):
            saw_config = True
            route = None
            values = line[len("Name servers are"):].strip()
            if values != "255.255.255.255":
                _dns_host_addresses(addresses, context, route, values)
        elif route and nxos.service_address(line):
            _dns_host_addresses(addresses, context, route, line)
        elif (not re.fullmatch(r"Name/address lookup (?:uses|does not use) domain service", line)
              and not re.fullmatch(r"Vrf\s+Use-vrf\s+Token\s+Config", line)):
            raise _service_unreadable()
    raise _service_unreadable()


def _dns_host_addresses(addresses, context, route, values):
    for value in values.split():
        address = nxos.service_address(value)
        if address is None:
            raise _service_unreadable()
        key = address if context == "default" else context + "/" + address
        entry = {"vrf": route} if route and route != "default" else {}
        if key in addresses and addresses[key] != entry:
            raise _service_unreadable()
        addresses[key] = entry


def observe_service(access, plan):
    table, key = plan["table"], plan["key"]
    try:
        configured = _configured_state(access, plan)
        if table in (nxos.DNS_SERVER, nxos.DNS_DOMAIN):
            # NX-OS network-operator cannot run show hosts. The write credential supplies a separate
            # operational read, which must agree with the running-config view before and after a write.
            status, text = access.query_status(SERVICE_COMMANDS[table])
        else:
            status, text = access.check_query_status(SERVICE_COMMANDS[table])
    except current_host(Role.ADMIN).access.AccessError as exc:
        raise service_read_error(exc) from None
    except SnapshotRejected:
        raise _service_unreadable() from None
    if status or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]|--More--", text):
        raise _service_unreadable()
    if table == nxos.NTP_SERVER:
        present = key in _ntp_servers(text)
        if present != (configured is not None):
            raise _service_unreadable()
        observed = configured
    elif table in nxos.SERVICE_SOURCE_PREFIX:
        configured = configured or {}
        observed = _source_interface(table, text)
    elif table == nxos.SYSLOG_SERVER:
        entry = _logging_servers(text).get(key)
        if entry is None:
            observed = None
        elif entry["severity"] in LOG_LEVELS:
            observed = {"severity": str(LOG_LEVELS.index(entry["severity"]))}
            if entry["VRF"] != "default":
                observed["vrf"] = entry["VRF"]
        else:
            raise _service_unreadable()
        if configured is not None:
            configured = {"severity": "5", **configured}
    else:
        domains, addresses = _dns_hosts(text)
        if table == nxos.DNS_DOMAIN:
            configured = configured or {}
            observed = domains.get(key, {})
        else:
            observed = addresses.get(key)
    if observed != configured:
        raise _service_unreadable()
    return configured


def _interface_command(key):
    for pattern, prefix in ((nxos.SVI, "vlan "), (nxos.LOOPBACK, "loopback ")):
        match = pattern.fullmatch(key)
        if match:
            return prefix + match[1]
    return key


def _acl_read_error(exc):
    if re.search(r"timed out|timeout", str(exc), re.IGNORECASE):
        return Rejected(["the NX-OS ACL read timed out"], reason_codes=["nxos_acl_read_timeout"])
    return nxos.acl_unreadable("readback or preflight")


def acl_plan_prechecks(access, plan, snapshot_text):
    snapshot = nxos.load(snapshot_text, plan["firmware"])
    table, key = plan["table"], plan["key"]
    bindings = nxos.acl_references(snapshot, key) if table == nxos.ACL_TABLE else {key}
    if not bindings:
        return
    try:
        _require_oob_management(access, snapshot)
        for interface in sorted({binding.split(":")[0] for binding in bindings}):
            message = "ACL changes on active interface %s require endpoint_impact naming %s" % (interface, key)
            impact = plan.get("endpoint_impact") == key
            if nxos.SVI.fullmatch(interface):
                state = access.query("show interface " + _interface_command(interface))
                if nxos.svi_operational(state, interface) and not impact:
                    raise Rejected([message], reason_codes=["endpoint_impact_required"])
                continue
            short = nxos.short_name(interface)
            routed = nxos.acl_port_is_routed(snapshot, interface)
            status = nxos.status_row(access.query(f"show interface {interface} status"), interface)
            if status is None:
                raise nxos.acl_unreadable("port status")
            active = status["status"] == "connected"
            if status["status"] not in ("connected", "notconnec", "notconnect", "disabled") or short in nxos.trunk_ports(
                    access.query(QUERY_TRUNKS)):
                raise Rejected(["the ACL port has an unsupported state or is an uplink"], reason_codes=["port_uplink"])
            if (status["vlan"] == "routed") != routed:
                raise nxos.acl_unreadable("port mode in the running configuration")
            if not routed and not status["vlan"].isdigit():
                raise nxos.acl_unreadable("access port VLAN")
            if short in nxos.lldp_ports(access.query(QUERY_LLDP)):
                raise Rejected(["the ACL port has an LLDP neighbor"], reason_codes=["port_lldp_neighbor"])
            if short in nxos.cdp_ports(access.query("show cdp neighbors")):
                raise Rejected(["the ACL port has a CDP neighbor"], reason_codes=["port_cdp_neighbor"])
            if active and not impact:
                raise Rejected([message], reason_codes=["endpoint_impact_required"])
            if nxos.learned_macs(access.query(f"show mac address-table interface {interface}")) and not active:
                raise Rejected(["the ACL port has a learned MAC address"], reason_codes=["port_learned_mac"])
    except current_host(Role.ADMIN).access.AccessError as exc:
        raise _acl_read_error(exc) from None


def _acl_check_query(access, command):
    read_status = getattr(access, "check_query_status", None)
    status, text = read_status(command) if read_status else (0, access.check_query(command))
    if status or nxos.cli_error(text):
        raise nxos.acl_unreadable("query")
    return text


ACL_SUMMARY_INTERFACE = re.compile(r"([A-Za-z][\w./-]*) - (ingress|egress) \([A-Za-z0-9 -]+\)")
ACL_ACTIVE_LABEL = "Active on interfaces:"


def acl_summary(text, family, name):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    if (len(lines) < 4 or lines[0] != f"{family.upper()} ACL {name}"
            or lines[2] != "Configured on interfaces:" or lines.count(ACL_ACTIVE_LABEL) != 1):
        raise nxos.acl_unreadable("summary")
    count = re.fullmatch(r"Total ACEs Configured: ([0-9]+)", lines[1])
    boundary = lines.index(ACL_ACTIVE_LABEL)
    if count is None or boundary < 3:
        raise nxos.acl_unreadable("summary")

    def interfaces(rows):
        matches = [ACL_SUMMARY_INTERFACE.fullmatch(row) for row in rows]
        if any(match is None for match in matches):
            raise nxos.acl_unreadable("summary interfaces")
        return {(match[1], "in" if match[2] == "ingress" else "out") for match in matches}

    configured = interfaces(lines[3:boundary])
    active = interfaces(lines[boundary + 1:])
    if not active <= configured:
        raise nxos.acl_unreadable("agreement between configured and active interfaces")
    return int(count[1]), configured


def _read_acl(access, family, name):
    cli = nxos.ACL_FAMILIES[family]
    command = f"show {cli} access-lists {name}"
    summary = acl_summary(_acl_check_query(access, command + " summary"), family, name)
    text = _acl_check_query(access, command)
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if not lines and summary is None:
        return None, set()
    header = ("IP" if family == "ipv4" else "IPv6") + " access list " + name
    if not lines or lines[0] != header or summary is None or any(not line[0].isspace() for line in lines[1:]):
        raise nxos.acl_unreadable("definition")
    try:
        rules = nxos.acl_rules(",".join(lines[1:]), family)
    except Rejected:
        raise nxos.acl_unreadable("entries") from None
    sequence = [int(line.split()[0]) for line in lines[1:]]
    count, configured = summary
    if len(rules) != count or sequence != list(rules):
        raise nxos.acl_unreadable("rule count or order")
    return ({"rules": ", ".join(rules.values())} if rules else {}), configured


def _read_acl_binding(access, plan, interface, family, direction, *, pending_acls=()):
    command = "show running-config interface " + _interface_command(interface)
    text = access.query(command)
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    header = f"interface {interface}"
    if (not lines or not lines[0].startswith("!Command: show running-config interface ")
            or sum(line == header for line in lines) != 1 or nxos.firmware_of(text) != plan["firmware"]
            or not text.replace("\r", "").endswith("\n\n") or nxos.cli_error(text)):
        raise nxos.acl_unreadable("interface configuration")
    body = lines[lines.index(header) + 1:]
    if any(not line.startswith(nxos.INDENT) for line in body):
        raise nxos.acl_unreadable("interface configuration")
    state = nxos.acl_binding_state([line.strip() for line in body], family, direction)
    names = {side["acl"] for side in (state, *plan.get("predicted", {}).values()) if side}
    for name in sorted(names):
        definition, configured = _read_acl(access, family, name)
        if definition is None and state.get("acl") != name and family + ":" + name in pending_acls:
            continue
        if not definition or ((interface, direction) in configured) != (state.get("acl") == name):
            raise nxos.acl_unreadable("agreement between the interface and the check account's ACL summary")
    return state


def observe_acl(access, plan, *, pending_acls=()):
    try:
        if plan["table"] == nxos.ACL_TABLE:
            return _read_acl(access, *plan["key"].split(":"))[0]
        return _read_acl_binding(access, plan, *plan["key"].split(":"), pending_acls=pending_acls)
    except current_host(Role.ADMIN).access.AccessError as exc:
        raise _acl_read_error(exc) from None


def observe_state(access, plan):
    key, table = plan["key"], plan["table"]
    if table == nxos.RELAY_TABLE:
        return relay_readback(access, plan)
    state = _configured_state(access, plan)
    if table == nxos.ROUTE_TABLE:
        vrf, network = nxos.route_key(key)
        family = "ip" if network.version == 4 else "ipv6"
        seen = route_readback(access.check_query("show %s static-route vrf %s" % (
            family, vrf or "default")), key)
        if seen is not None and state is not None and network.version == 4:
            # NX-OS configured-route CLI has no preference column for IPv4.
            seen["distance"] = state["distance"]
        return seen

    interface = _interface_command(key)
    command = "show interface " + interface
    text = access.check_query(command)
    if state is None and "Syntax error while parsing '%s'" % command in text:
        return None
    if not re.search(r"^%s is " % re.escape(key), text, re.MULTILINE) or state is None:
        raise nxos.unreadable("interface")
    if nxos.ETHERNET.fullmatch(key):
        status = nxos.status_row(access.check_query("show interface %s status" % key), key)
        if status is None or not status["status"] or not status["vlan"]:
            raise nxos.unreadable("physical port status")
        if (status["vlan"] == "routed") != (state.get("mode") == "routed"):
            raise nxos.unreadable("agreement between physical port status and configured mode")
        admin = re.findall(r"^admin state is (up|down),.*$", text, re.MULTILINE)
        disabled = state.get("admin-state") == "disabled"
        if admin != (["down"] if disabled else ["up"]) or (status["status"] == "disabled") != disabled:
            raise nxos.unreadable("agreement between physical port status and configured admin state")
    addresses = INTERFACE4.findall(text)
    if len(addresses) > 1:
        raise nxos.unreadable("IPv4 interface address")
    state.pop("ipv4-address", None)
    if addresses:
        state["ipv4-address"] = nxos.canonical_address("ipv4-address", addresses[0])
    if "ipv6-address" in state:
        answer = access.check_query("show ipv6 interface " + interface)
        if not re.search(r"^%s, Interface status:" % re.escape(key), answer, re.MULTILINE):
            raise nxos.unreadable("IPv6 interface")
        addresses = INTERFACE6.findall(answer)
        if len(addresses) != 1:
            raise nxos.unreadable("IPv6 interface address")
        state["ipv6-address"] = nxos.canonical_address("ipv6-address", addresses[0])
    return state


def observe_vlan(access, plan, *, pending_ports=()):
    key = plan["key"]
    shown = nxos.vlan_status(access.check_query("show vlan id %s" % key), key)
    if shown is None:
        return None
    if shown["status"] != "active" or set(shown["ports"]) - set(pending_ports):
        raise nxos.unreadable("unused active VLAN %s" % key)
    return {} if shown["name"] == nxos.vlan_name(key) else {"name": shown["name"]}


def observe(access, plan):
    if cisco_routing.registered("nxos", plan["table"]):
        return cisco_routing.observe(access, plan, nxos.load, nxos.Entry)
    if plan["table"] in cisco_port_settings.TABLES:
        return cisco_port_settings.observe(access, plan)
    if cisco_identity.supports(plan.get("platform"), plan["table"]):
        return cisco_identity.observe(access, plan)
    if plan["table"] in nxos.ACL_TABLES:
        return observe_acl(access, plan)
    if plan["table"] in nxos.SERVICE_TABLES:
        return observe_service(access, plan)
    if plan["table"] in nxos.STATE_TABLES:
        return observe_state(access, plan)
    key = plan["key"]
    table = plan["table"]
    if table == nxos.BOUNCE_TABLE:
        return {"admin-state": "disabled"} if interface_operational(access, key)["admin"] == "down" else {}
    if table == nxos.CHANNEL_TABLE:
        row = _channel_summary(access).get(key)
        if row is None:
            return None
        shown = nxos.switchport(access.check_query("show interface %s switchport" % key), key)
        if row["layer"] != "S" or shown["switchport"] != "Enabled" or shown["mode"] not in ("access", "trunk"):
            raise nxos.unreadable("Layer 2 port-channel mode")
        return {"mode": shown["mode"]}
    if table == nxos.CHANNEL_MEMBER_TABLE:
        for row in _channel_summary(access).values():
            if key in row["members"]:
                if row["protocol"] != "LACP":
                    raise nxos.unreadable("LACP member protocol")
                return {"group": row["group"]}
        return {}
    if table in nxos.VPC_TABLES:
        topology = _vpc_summary(access)
        if table == nxos.VPC_DOMAIN_TABLE:
            if topology["domain"] is None:
                return None
            if topology["domain"] != key:
                raise nxos.unreadable("vPC domain identity")
            return _keepalive(access)
        short = nxos.short_name(key)
        if table == nxos.VPC_PEER_LINK_TABLE:
            return {"peer-link": "enabled"} if topology["peer_link"] == short else {}
        group = topology["assignments"].get(short)
        return {"vpc-id": group} if group is not None else {}
    if plan["table"] == nxos.VLAN_TABLE:
        return observe_vlan(access, plan)
    if plan["table"] == nxos.MEMBERSHIP_TABLE:
        return nxos.membership_status(access.check_query("show interface %s switchport" % key), key)
    description = nxos.description_row(access.check_query(QUERY_DESCRIPTIONS), key)
    status = nxos.status_row(access.check_query("show interface %s status" % key), key)
    if description is None or status is None:
        return None
    state = {"description": description} if description else {}
    if status["status"] == "disabled":
        state["admin-state"] = "disabled"
    return state


def foreign_sessions(access, device) -> int:
    return nxos.users(access.query(QUERY_USERS))[1]


def request(action, device, port, reason, user_request, request_id, endpoint_impact=None):
    body = {"device": device, "table": TABLES[action], "op": "update", "key": str(port), "reason": reason,
            "user_request": user_request, "request_id": request_id, "changes": {"admin-state": "disabled"}}
    if endpoint_impact is not None:
        body["endpoint_impact"] = endpoint_impact
    return current_host(Role.ADMIN).request.parse_request(json.dumps(body).encode("utf-8"))


def preview(runtime, device, action, cycle_request):
    execute = current_host(Role.ADMIN).execute

    try:
        plans = []
        result, refused = execute.preview_plan(runtime, device, cycle_request, action=action, plan_out=plans)
    except Exception as exc:
        # The host passes a busy device unchanged, not as the api refusal. It counts, an exhausted budget does not.
        if execute.counts_as_rejection(exc):
            execute.count_rejection(runtime)
        raise
    if refused:
        execute.count_rejection(runtime)
    if "commands" in result:
        result = dict(result, operation=action, hold_seconds=HOLD_SECONDS)
    if plans:
        # run_bounce sends the commands, waits HOLD_SECONDS and sends the inverse
        result["cycle_commands"] = [*plans[0]["commands"], *plans[0]["inverse"]]
    return result


def apply(runtime, device, action, cycle_request, *, expected_plan_sha256=None):
    execute = current_host(Role.ADMIN).execute

    try:
        expected = execute.expected_plan(cycle_request, expected_plan_sha256)
    except Rejected:
        execute.count_rejection(runtime)
        raise
    return execute.apply_counted(runtime, device, cycle_request, expected_plan=expected, action=action)


def switch_bounce_budget(device):
    return HOLD_SECONDS + current_host(Role.ADMIN).endpoint_neighbors.SWITCH_RETURN_SECONDS + WRITE_BUDGET_SECONDS + (
        READBACK_BUDGET_SECONDS + device.confirm_margin_seconds)


SWITCH_MARGIN_REASON = "the NX-OS safeguard cannot cover the 180-second downstream switch return and reserves"
SWITCH_MARGIN_CODE = "port_safeguard_margin"


def _bounce_discovery_context(plan):
    impact = plan["port_impact"]
    return {"tagged": impact.get("discovery_tagged", impact["mode"] == "trunk")}


def _stop_switch_bounce(runtime, access, record, plan):
    host = current_host(Role.ADMIN)
    engine, execute = host.engine, host.execute

    try:
        cleaned, detail = discard_installation(access, record, execute.spec(record))
        if cleaned and engine.verify(plan, access.snapshot().encode(), expect="before")["result"] == "match":
            execute.step(runtime, record, "safeguard_removed", detail)
            return execute.finish(runtime, record, "rejected", SWITCH_MARGIN_REASON, reason_code=SWITCH_MARGIN_CODE)
    except Exception:
        pass
    return execute.finish(runtime, record, "unknown", "unused bounce safeguard cleanup unverified")


def run_bounce(runtime, adapter, access, record, plan, device, due):
    host = current_host(Role.ADMIN)
    admin_accounts, audit_gate, engine = host.admin_accounts, host.audit_gate, host.engine
    endpoint_neighbors, execute = host.endpoint_neighbors, host.execute

    step, settle, finish = execute.step, execute.settle_after_expiry, execute.finish
    key, spec = plan["key"], execute.spec(record)
    switch = endpoint_neighbors.approved_switch(plan)
    context = _bounce_discovery_context(plan) if switch else {}
    remaining = lambda: due - runtime.monotonic()
    if switch and remaining() < switch_bounce_budget(device):
        return _stop_switch_bounce(runtime, access, record, plan)
    deadline = execute.Deadline(runtime, remaining(), "bounce safeguard expired")
    try:
        original = deadline.read(access, interface_operational, key)
        if original != {"admin": "up", "link": plan["cycle_state"]["link"]}:
            raise nxos.unreadable("port state since preview")
        if switch:
            count, neighbors = port_neighbors(
                lambda command: deadline.read(access, lambda reader: reader.query(command)), key, **context)
            if count != 1 or endpoint_neighbors.ordered(neighbors) != switch:
                raise Rejected(["the downstream switch changed after preflight"], reason_codes=["plan_changed"])
    except Exception as exc:
        step(runtime, record, "port_state_unreadable", type(exc).__name__)
        return settle(runtime, access, record, plan, "bounce preflight changed", due)
    wait = endpoint_neighbors.SWITCH_RETURN_SECONDS if switch else LINK_WAIT_SECONDS
    refused = before_write(access, record, remaining() - HOLD_SECONDS - wait, device)
    if switch and remaining() < switch_bounce_budget(device):
        step(runtime, record, "change_not_written", SWITCH_MARGIN_REASON)
        return _stop_switch_bounce(runtime, access, record, plan)
    if refused is not None:
        step(runtime, record, "change_not_written", refused)
        return settle(runtime, access, record, plan, "no time left to write", due)
    record["cycle"] = {"before": original}
    step(runtime, record, "change_start")
    failure = None
    access.line_guard = lambda: line_allowed(remaining())
    try:
        access.apply(plan["commands"], spec)
        disabled = deadline.read(access, interface_operational, key)
        record["cycle"]["off"] = disabled
        if disabled != {"admin": "down", "link": "down"}:
            raise nxos.unreadable("port shutdown readback")
        step(runtime, record, "port_off")
        runtime.sleep(HOLD_SECONDS)
    except Exception as exc:
        failure = "bounce shutdown unverified"
        step(runtime, record, "change_failed", type(exc).__name__)
    finally:
        try:
            # The shutdown may have succeeded even if its SSH session failed. Send the inverse in a fresh session.
            access.apply(plan["inverse"], spec)
            step(runtime, record, "port_restore_sent")
        except Exception as exc:
            failure = "bounce restore unverified"
            step(runtime, record, "port_restore_failed", type(exc).__name__)
        finally:
            access.line_guard = None
    if failure is not None:
        return settle(runtime, access, record, plan, failure, due)
    try:
        reserve = device.confirm_margin_seconds + (READBACK_BUDGET_SECONDS if switch else 0)
        until = min(runtime.monotonic() + wait, due - reserve)
        link_deadline = execute.Deadline(runtime, until - runtime.monotonic(), "bounce link readback expired")

        def query(command):
            return link_deadline.read(access, lambda reader: reader.check_query(command))

        # NX-OS prints the remaining hold time of a discovery entry, not its age: the switch counts only with the
        # link up after the link-down readback of the shutdown above (endpoint_neighbors.ReturnWatch).
        watch = endpoint_neighbors.ReturnWatch(port_neighbors, plan, runtime.monotonic(), gap=True, **context)
        state = None
        while True:
            now = runtime.monotonic()
            try:
                state = link_deadline.read(access, interface_operational, key)
            except endpoint_neighbors.retryable_read_errors():
                if not switch:
                    raise
                state = None
            if state is not None:
                if state["admin"] != "up":
                    break
                if switch:
                    if watch.returned(query, state["link"] == "up", now):
                        state["neighbor_chassis"] = endpoint_neighbors.chassis_ids(switch)
                        break
                elif original["link"] == "down" or state["link"] == "up":
                    break
            if not link_deadline.poll(2):
                if state is None:
                    raise nxos.unreadable("restored interface state")
                break
        record["cycle"]["after"] = state
        if state["admin"] != "up":
            raise nxos.unreadable("restored administrative state")
    except Exception as exc:
        step(runtime, record, "postcheck_failed", type(exc).__name__)
        return settle(runtime, access, record, plan, "bounce readback unverified", due)
    if original["link"] == "up" and state["link"] != "up":
        failure = "link not up after the bounce"
        step(runtime, record, "postcheck_failed", failure)
        return settle(runtime, access, record, plan, failure, due)
    if switch and "neighbor_chassis" not in state:
        failure = "approved downstream switch chassis did not return after the bounce"
        step(runtime, record, "postcheck_failed", failure)
        return settle(runtime, access, record, plan, failure, due)
    try:
        step(runtime, record, "port_restored", state["link"])
        text = deadline.read(access, lambda reader: reader.snapshot())
        if (admin_accounts.observe(runtime, adapter, access, device, text) != record["accounts"]
                or engine.verify(plan, text.encode(), expect="before")["result"] != "match"):
            raise nxos.unreadable("restored configuration")
        record["audit_coverage"] = audit_gate.evaluate("nxos", text, record["audit_policy"], plan["table"],
                                                       record["audit_before"])
        step(runtime, record, "postcheck_passed")
    except Exception as exc:
        step(runtime, record, "postcheck_failed", type(exc).__name__)
        return settle(runtime, access, record, plan, "bounce readback unverified", due)
    if remaining() < device.confirm_margin_seconds:
        return settle(runtime, access, record, plan, "no time left to confirm", due)
    step(runtime, record, "confirm_start")
    if not remove_safeguard(access, record, spec):
        return settle(runtime, access, record, plan, "confirmation unverified", due)
    try:
        result = engine.verify(plan, access.snapshot().encode(), expect="before")
    except Exception:
        return finish(runtime, record, "unknown", "final check unavailable")
    if result["result"] != "match":
        return finish(runtime, record, "unknown", "foreign change after the safeguard was removed", result["differences"])
    # The preflight required running and startup to agree. The inverse restored that configuration.
    if not execute.persist(runtime, adapter, access, record):
        return finish(runtime, record, "confirmed", "not persisted")
    return finish(runtime, record, "confirmed")


def recover_bounce(runtime, adapter, access, record, plan, restored):
    host = current_host(Role.ADMIN)
    endpoint_neighbors, execute = host.endpoint_neighbors, host.execute

    if not restored:
        return execute.finish(runtime, record, "unknown", "interrupted; bounce configuration differs")
    after = record.get("cycle", {}).get("after", {})
    try:
        state = interface_operational(access, plan["key"])
        if switch := endpoint_neighbors.approved_switch(plan):
            if (after.get("neighbor_chassis") != endpoint_neighbors.chassis_ids(switch)
                    or not endpoint_neighbors.switch_returned(port_neighbors, access.check_query, plan,
                                                              **_bounce_discovery_context(plan))):
                return execute.finish(runtime, record, "unknown", "interrupted; downstream switch restoration unverified")
    except endpoint_neighbors.retryable_read_errors():
        return execute.finish(runtime, record, "unknown", "interrupted; bounce link unreadable")
    if state["admin"] != "up" or (plan["cycle_state"]["link"] == "up" and (
            after.get("link") != "up" or state["link"] != "up")):
        return execute.finish(runtime, record, "unknown", "interrupted; bounce link restoration unverified")
    saved = execute.persist(runtime, adapter, access, record)
    return execute.finish(runtime, record, "confirmed", "confirmed before the interruption" if saved else "not persisted")


# ---- 1.0.12 nxos targeted clear: targeted clear of counters, MAC and ARP/ND entries (nxos_clear) ----

def clear_device_prechecks(access, device, snapshot_text) -> str:
    """What a clear needs from the switch: the running version (for firmware_support, never a block). The safeguard
    preconditions of a configuration change (feature scheduler, no unsaved configuration, no open session) do not
    apply: a clear writes no configuration and has no timed return."""
    try:
        return nxos.nxos_version(access.query(QUERY_VERSION))
    except current_host(Role.ADMIN).access.AccessError:
        raise Rejected(["the NX-OS version could not be read before the clear"],
                       reason_codes=["clear_readback_unreadable"]) from None


def observe_clear(access, table, target):
    try:
        text = access.check_query(target.read)
    except current_host(Role.ADMIN).access.AccessError:
        raise Rejected(["the check account could not read the NX-OS clear target"],
                       reason_codes=["clear_readback_unreadable"]) from None
    return nxos_clear.observation(table, target, text)


def _lldp_neighbors(access) -> set:
    """Ports with an LLDP neighbor; a switch with `feature lldp` disabled (measured on the switch-pair nodes: `show lldp
    neighbors` is a syntax error there) has none; an unknown feature state is unreadable."""
    state = nxos.feature_state(access.query(QUERY_FEATURE), "lldp")
    if state == "disabled":
        return set()
    if state != "enabled":
        raise nxos.unreadable("LLDP feature state")
    return nxos.lldp_ports(access.query(QUERY_LLDP))


def clear_prechecks(access, device, table, target, before, snapshot_text="") -> list:
    """A read that fails or times out refuses the clear with its own code (nothing was sent)."""
    try:
        return _clear_prechecks(access, device, table, target, before, snapshot_text)
    except current_host(Role.ADMIN).access.AccessError:
        raise Rejected(["a read before the NX-OS clear failed or timed out"],
                       reason_codes=["clear_readback_unreadable"]) from None


def _clear_prechecks(access, device, table, target, before, snapshot_text="") -> list:
    """The protections of the port path apply to the clear scope and to every learned entry it removes: protected
    interfaces and VLANs, management interfaces and the management VRF, trunks, port-channels, peer-links and other
    non-Ethernet ports, ports with an LLDP or CDP neighbor (uplinks), and an SVI that carries the Admin SSH session.
    An unreadable answer refuses the clear."""
    protected = device.protected
    interfaces = {nxos_clear.ethernet(name) or name.casefold()
                  for name in (*protected.get("interface", ()), *protected.get("ports", ()))}
    vlans = {str(name) for name in protected.get("vlan", ())}
    if target.key.casefold() in {str(name).casefold() for name in protected.get(table, ())}:
        _refuse_clear("%s is protected" % target.key)
    if target.vrf is not None and target.vrf.casefold() == "management":
        _refuse_clear("VRF management carries the management interface")
    learned = [entry for entry in before.get("entries", ()) if entry["dynamic"]]
    ports, svis, mgmt = set(), set(), False
    if table == "port-counters":
        ports.add(nxos.short_name(target.value))
    for entry in learned:
        if table == "mac-address-table":
            ports.add(entry["port"])
            if entry["vlan"] in vlans:
                _refuse_clear("a learned entry is in the protected VLAN %s" % entry["vlan"])
            if entry["vlan"].isdigit():
                svis.add("Vlan" + entry["vlan"])
            if entry["flags"].strip("*") or not nxos.SHORT_PORT.fullmatch(entry["port"]) or not entry["port"].startswith("Eth"):
                _refuse_clear("a learned entry is not on a physical Ethernet port (port-channel, peer-link or "
                              "overlay)")
        else:
            name = entry["interface"]
            mgmt = mgmt or nxos.MANAGEMENT.fullmatch(name) is not None
            match = nxos.SVI.fullmatch(name)
            if match:
                svis.add(name)
                if match[1] in vlans:
                    _refuse_clear("a learned entry is on the protected interface %s" % name)
            elif name.startswith(("Ethernet", "port-channel", "Eth", "Po")):
                ports.add(nxos.short_name(name))
    if mgmt:
        _refuse_clear("a learned entry is on the management interface")
    learned_interfaces = {entry["interface"] for entry in learned if "interface" in entry}
    named = sorted(name for name in ports | learned_interfaces
                   if (nxos_clear.ethernet(name) or name.casefold()) in interfaces)
    if named:
        _refuse_clear("interface %s is protected" % ",".join(named))
    if ports:
        uplinks = sorted(ports & (nxos.trunk_ports(access.query(QUERY_TRUNKS)) | _lldp_neighbors(access)
                                  | nxos.cdp_ports(access.query("show cdp neighbors"))))
        if uplinks:
            _refuse_clear("port %s is a trunk or has an LLDP or CDP neighbor (uplink or managed device)"
                          % ",".join(uplinks))
        if any(port.startswith("Po") for port in ports):
            _refuse_clear("a port-channel is not cleared")
    if svis and snapshot_text:
        snapshot = nxos.load(snapshot_text, None)
        for svi in sorted(svis):
            _protect_svi_ssh(access, snapshot, svi)
    return ["scope: %s; not protected, no trunk, LLDP or CDP neighbor, no management path"
            % (", ".join(sorted(ports | svis)) or target.key)]
