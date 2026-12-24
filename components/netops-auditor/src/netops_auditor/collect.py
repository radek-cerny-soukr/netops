from __future__ import annotations

import hashlib
import json
import re
import types
from dataclasses import replace

from netops_core import completeness, ssh, ssh_collection  # noqa: F401 (ssh: the transport under collect.ssh)
from netops_core import transport_rest as rest, transport_ssh
from netops_core.completeness import COMPLETENESS_SECTION, auxiliary_visibility as _auxiliary_visibility
from netops_core.ssh_collection import (
    CHANNEL_FILE, CHANNEL_SSH, EMPTY_SHA256, OUTCOME_FAILED, OUTCOME_OK, Snapshot,
    described, finished, incomplete_ssh, moment, read_exec, ssh_failure, ssh_source,
)
from netops_core.transport_ssh import SSH_MAX_RESPONSE_BYTES, SSH_TIMEOUT_SECONDS
from netops_core import legacy_ssh as legacy
from netops_core.platforms import MANIFEST, device_identity

from . import l1_cli, l1_junos, platforms
from .platforms import (
    HIDDEN, INCOMPLETE, UNPROVEN, VISIBLE,
    SectionVisibility, SnapshotMetadata, SSHStep,
)
from .inputs import InputError, read_regular
from .plugin_host import CollectError, bind_collection, capability, converting, lx_layer, plugin_call, ru_layer, xt_layer
from .plugin_host import host as _host_services

fabric_engine = xt_layer("identity.fabric_engine")
# The Switch Engine (EXOS) steps of this collector are in the audit layer of the Extreme plugin (through the
# registry); they get the collection services of this host and its platform key.
exos_collect = xt_layer("audit.exos_collect")
l1_fabric_engine = xt_layer("audit.l1_fabric_engine")
# The Linux steps and the snapshot format are in the audit layer of the Linux plugin.
linux_collect = lx_layer("audit.linux_collect")
l1_linux = lx_layer("audit.l1_linux")
# The Ruckus snapshot format is in the audit layer of the Ruckus plugin.
l1_ruckus = ru_layer("audit.l1_ruckus")
ZONEFLEX_PLATFORM = ru_layer("identity.ruckus_zoneflex").PLATFORM

CHANNEL_REST = "fortios-rest"
PLATFORM_FORTIOS = "fortios"
PLATFORM_EXOS = "exos"
PLATFORM_FABRIC_ENGINE = "fabric-engine"
PLATFORM_FORTIADC = "fortiadc"
PLATFORM_FORTISWITCH = "fortiswitch"
PLATFORM_LINUX = "linux"
PLATFORM_RUCKUS = "ruckus"
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
FORTIADC_MODULE_REQUIRED = "platform fortiadc needs its audit module, which is not installed"


def _plugin_query(platform, name, device, **request):
    return plugin_call(name, platform, dict(device=device, **request), target=device.strip(),
                       device=device, session=request.get("session"))


def fortiadc_failure(error, login):
    return plugin_call("fortiadc_failure", PLATFORM_FORTIADC, dict(error=error, login=login))


@converting()
def collect_file(device, platform, source, profile, now=None) -> tuple:
    rest.checked_text("device", device)
    rest.checked_text("platform", platform)
    rest.checked_text("source", source)
    rest.checked_text("profile", profile)
    clock = rest.clock(now)
    started_at = moment(clock)
    try:
        data = read_regular(source, MAX_SNAPSHOT_BYTES)
    except OSError as error:
        raise CollectError(
            "cannot read snapshot: %s" % error,
            finished(device, source, started_at, clock, EMPTY_SHA256, 0, OUTCOME_FAILED),
        )
    except InputError as error:
        raise CollectError(
            "cannot read snapshot %s: %s" % (source, error),
            finished(device, source, started_at, clock, EMPTY_SHA256, 0, OUTCOME_FAILED),
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CollectError(
            "snapshot is not valid UTF-8 (%s): %s" % (source, error.reason),
            finished(device, source, started_at, clock,
                      EMPTY_SHA256 if platform == PLATFORM_RUCKUS else hashlib.sha256(data).hexdigest(),
                      0 if platform == PLATFORM_RUCKUS else len(data), OUTCOME_FAILED),
        )
    if platform == PLATFORM_RUCKUS:
        try:
            text = l1_ruckus.parse(text).text()
        except l1_ruckus.ParseError as error:
            raise CollectError(str(error), finished(device, source, started_at, clock,
                                                     EMPTY_SHA256, 0, OUTCOME_FAILED)) from None
        data = text.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    event = finished(device, source, started_at, clock, digest, len(data), OUTCOME_OK)
    snapshot = Snapshot(
        device=device,
        platform=platform,
        channel=CHANNEL_FILE,
        source=source,
        sha256=digest,
        size_bytes=len(data),
        collected_at=event.finished_at,
        profile=profile,
        text=text,
    )
    return snapshot, event


@converting()
def collect_fortios_rest(device, host, credential, profile, tls_fingerprint=None,
                         timeout=rest.REST_TIMEOUT_SECONDS, max_response_bytes=rest.REST_MAX_BODY_BYTES,
                         opener=None, now=None) -> tuple:
    rest.checked_text("device", device)
    return _plugin_query(
        PLATFORM_FORTIOS, "collect_rest", device, address=host, credential=credential, profile=profile,
        tls_fingerprint=tls_fingerprint, timeout=timeout, max_response_bytes=max_response_bytes, opener=opener, now=now,
    )


RUNNING = "show running-config"
SNMP_USERS = SSHStep("show snmp user", section="snmp users")
JUNOS_CONFIG = "show configuration | display set | no-more"
JUNOS_INHERITANCE = "show configuration | display inheritance | display set | no-more"


SSH_STEPS = {
    PLATFORM_FORTIOS: capability("ssh_steps", PLATFORM_FORTIOS),
    PLATFORM_EXOS: exos_collect.SSH_STEPS,
    "cisco-ios": (
        SSHStep(RUNNING, snapshot=True), SSHStep("show privilege", section="privilege"),
        SSHStep("show parser view", section="cli view"), SNMP_USERS,
        SSHStep("show ip ssh", section="ip ssh"),
    ),
    "cisco-nxos": (
        SSHStep(RUNNING, snapshot=True), SNMP_USERS, SSHStep("show nxapi", section="nxapi listener"),
        SSHStep("show user-account", section="session role"),
    ),
    "arista-eos": (SSHStep(RUNNING, snapshot=True), SNMP_USERS,
                   SSHStep("show users detail | json", section="session role")),
    # The FortiADC steps live in the mandatory fortiadc_audit module (identity, then the export).
    PLATFORM_FORTIADC: (),
    # The FortiSwitch steps live in fortiswitch_audit (one session on the FortiLink controller).
    PLATFORM_FORTISWITCH: (),
    PLATFORM_FABRIC_ENGINE: (),
    PLATFORM_RUCKUS: (),
    "juniper-junos": (
        SSHStep(JUNOS_CONFIG, snapshot=True), SSHStep(JUNOS_INHERITANCE, section="inheritance"),
        SSHStep("show cli authorization", section="session role"),
    ),
    PLATFORM_LINUX: linux_collect.SSH_STEPS,
}


def check_delegated_target(record, section, credential) -> None:
    """Delegation uses fixed SSH commands and a directly enrolled key."""
    platform = platforms.catalog_key(record.platform)
    if platform == PLATFORM_RUCKUS:
        allowed_profiles = (None,) if record.platform == ZONEFLEX_PLATFORM else (None, "rsa-sha1")
        if (section.channel != CHANNEL_SSH or not record.host_key or record.legacy_ssh not in allowed_profiles
                or getattr(credential, "kind", None) != "password"):
            raise CollectError("Ruckus delegation requires pinned SSH, a supported SSH profile and an enrolled password")
        return
    if platform == PLATFORM_FORTIOS:
        allowed = plugin_call("fortios_delegated_target_allowed", platform,
                              dict(record=record, section=section, credential=credential, channel_ssh=CHANNEL_SSH))
    else:
        allowed = (platform in (PLATFORM_FABRIC_ENGINE, PLATFORM_LINUX) and section.channel == CHANNEL_SSH
                   and record.host_key and not record.legacy_ssh and credential is not None)
    if not allowed:
        raise CollectError("Delegation requires SSH on FortiOS, Fabric Engine, Linux, Ruckus Unleashed or "
                           "Ruckus ZoneFlex with a pinned public host key and an enrolled credential")


@converting()
def collect_ssh(
    device,
    platform,
    address,
    port,
    credential,
    host_key_fingerprint,
    legacy_ssh=None,
    timeout=SSH_TIMEOUT_SECONDS,
    run=None,
    keyscan=None,
    now=None,
    *,
    host_key=None,
    session=None,
    inventory_platform=None,
    max_response_bytes=SSH_MAX_RESPONSE_BYTES,
    exos_intent=None,
    fortiadc_tls_fingerprint=None,
    before_open=None,
    delegated=False,
    fortilink=None,
) -> tuple:
    """Collect over SSH, optionally borrowing the caller's pinned FortiOS session.

    The caller retains ownership of an open session and supplies the matching
    target and credential metadata. Otherwise Core verifies the enrolled key
    before opening a FortiOS session for the collection.

    Platform ``fortiswitch`` takes ``fortilink`` (``serial`` and ``known_switches``) and the
    address, port and pin of the switch's FortiLink controller, whose pin the switch inherits.
    """
    rest.checked_text("device", device)
    steps = transport_ssh.checked_platform(platform, SSH_STEPS)
    if platform == PLATFORM_FORTIADC:
        if not platforms.has_collector(platform):
            raise CollectError(FORTIADC_MODULE_REQUIRED)
        return _plugin_query(
            platform, "collect_ssh", device, address=address, port=port, credential=credential,
            host_key_fingerprint=host_key_fingerprint, host_key=host_key, legacy_ssh=legacy_ssh, timeout=timeout,
            session=session, max_response_bytes=max_response_bytes, now=now, tls_fingerprint=fortiadc_tls_fingerprint,
        )
    if platform == PLATFORM_FORTISWITCH:
        if fortilink is None:
            raise CollectError("platform fortiswitch is read through its FortiLink controller; name its serial")
        rest.checked_credential(credential)
        try:
            profile = legacy.checked(legacy_ssh)
        except legacy.LegacySshError as error:
            raise CollectError(str(error)) from None
        target = types.SimpleNamespace(platform=PLATFORM_FORTIOS, address=address, port=port, legacy_ssh=profile,
                                       host_key_fingerprint=host_key_fingerprint, host_key=host_key)
        return _plugin_query(
            platform, "collect_ssh", device, target=target, credential=credential, serial=fortilink.serial,
            known_switches=fortilink.known_switches, timeout=rest.checked_timeout(timeout),
            budget=rest.checked_budget(max_response_bytes), clock=rest.clock(now),
            before_open=before_open, session=session, inventory_platform=inventory_platform or PLATFORM_FORTISWITCH,
            controller=fortilink.controller,
        )
    if platform == PLATFORM_FORTIOS:
        return _plugin_query(
            platform, "collect_ssh", device, address=address, port=port, credential=credential,
            host_key_fingerprint=host_key_fingerprint, legacy_ssh=legacy_ssh, timeout=timeout, now=now,
            read_exec=read_exec, auxiliary_visibility=_auxiliary_visibility, described=described,
            host_key=host_key, session=session, inventory_platform=inventory_platform,
            max_response_bytes=max_response_bytes, before_open=before_open,
        )
    if platform == PLATFORM_RUCKUS:
        rest.checked_credential(credential)
        inventory_platform = inventory_platform or "ruckus_unleashed"
        target = types.SimpleNamespace(platform=inventory_platform, address=address, port=port, legacy_ssh=legacy_ssh,
                                       host_key_fingerprint=host_key_fingerprint, host_key=host_key)
        # The collectors of the Ruckus plugin's audit layer; their errors become this module's CollectError.
        adapter = (ru_layer("audit.ruckus_zoneflex_collect").collect_zoneflex if inventory_platform == ZONEFLEX_PLATFORM
                   else ru_layer("audit.ruckus_collect").collect_unleashed)
        snapshot, events = adapter(device, target, credential, rest.checked_timeout(timeout),
                                   rest.checked_budget(max_response_bytes), rest.clock(now), before_open, inventory_platform,
                                   PLATFORM_RUCKUS)
        tree = snapshot.metadata.tree if snapshot.metadata else None
        fields = tree.section("identity") if tree is not None else None
        if not fields or not fields.get("version") or not fields.get("model"):
            return snapshot, events
        os = ZONEFLEX_PLATFORM if inventory_platform == ZONEFLEX_PLATFORM else "ruckus_unleashed"
        identity = device_identity(os, fields["version"], fields["model"])
        return replace(snapshot, metadata=replace(snapshot.metadata, identity=identity)), events
    if platform == PLATFORM_FABRIC_ENGINE:
        # The Fabric Engine read plan of the Extreme plugin's audit layer; it gets the collection services of this
        # host and its errors become this module's CollectError.
        collect_fabric_engine = xt_layer("audit.fabric_engine_collect").collect_fabric_engine
        rest.checked_credential(credential)
        target = types.SimpleNamespace(
            platform=fabric_engine.PLATFORM, address=address, port=port, legacy_ssh=legacy_ssh,
            host_key_fingerprint=host_key_fingerprint, host_key=host_key,
        )
        with converting():
            return collect_fabric_engine(device, target, credential, rest.checked_timeout(timeout),
                                         rest.checked_budget(max_response_bytes), rest.clock(now), before_open,
                                         delegated, inventory_platform or fabric_engine.PLATFORM,
                                         _host_services().collect, PLATFORM_FABRIC_ENGINE)
    if platform == PLATFORM_EXOS:
        return ssh_collection.collect_ssh(
            {PLATFORM_EXOS: exos_collect}, device, platform, address, port, credential, host_key_fingerprint,
            legacy_ssh=legacy_ssh, timeout=timeout, run=run, keyscan=keyscan, now=now, host_key=host_key,
            inventory_platform=inventory_platform, max_response_bytes=max_response_bytes, exos_intent=exos_intent,
        )
    linux = platform == PLATFORM_LINUX
    with ssh_collection.open_channel(
        device, inventory_platform or platform, address, port, credential, host_key_fingerprint, steps[0].command,
        legacy_ssh_profile=legacy_ssh, timeout=timeout, max_response_bytes=max_response_bytes, run=run,
        keyscan=keyscan, now=now, host_key=host_key if linux else None, separate_log=True,
        before_open=before_open if linux else None,
    ) as opened:
        reading = opened.source, opened.login, opened.clock, opened.execute
        if linux:
            return linux_collect._collect_linux(device, inventory_platform or platform, steps, *reading,
                                                PLATFORM_LINUX)
        return _collect_exec(device, platform, inventory_platform or platform, steps, *reading)


EXEC_PLATFORMS = frozenset({"cisco-ios", "cisco-nxos", "arista-eos", "juniper-junos"})
IOS_HEADER = re.compile(r"Building configuration\.\.\.\s*\n\s*Current configuration\s*:\s*[1-9][0-9]* bytes[ \t]*\n")
EOS_HEADER = re.compile(r"! Command: show running-config(?: at line 1)?")


def _frame(platform, text, tree):
    data = text.lstrip("\n \t")
    if not text.endswith("\n"):
        return False
    if platform == "juniper-junos":
        return tree.malformed is None and bool(tree.statements or tree.hidden)
    if tree.unterminated is not None:
        return False
    if platform == "cisco-ios":
        header = IOS_HEADER.match(data)
        return (header is not None and data[header.end():].startswith("!\n")
                and data.rstrip().endswith("\nend") and completeness.has(tree, "version") and completeness.has(tree, "hostname"))
    if platform == "cisco-nxos":
        return (bool(data) and data.splitlines()[0].rstrip() == "!Command: show running-config"
                and all(completeness.has(tree, word) for word in ("version", "hostname", "interface")))
    data = data.removeprefix("> show running-config\n")
    return bool(data and EOS_HEADER.fullmatch(data.splitlines()[0].rstrip()) and data.rstrip().endswith("\nend"))


def _run_auxiliary(step, platform, tree, answers):
    if step.section in ("privilege", "session role"):
        return True
    if step.section == "ip ssh":
        return not tree.matching("ip", "ssh", "version")
    if step.section == "cli view":
        return "privilege" in answers
    if step.section == "nxapi listener":
        return completeness.has(tree, "feature", "nxapi") and not any(
            item.tokens[1:3] == ("http", "port") or item.tokens == ("nxapi", "http") and item.mode == "no"
            for item in tree.matching("nxapi")
        )
    if platform == "arista-eos":
        return any(item.mode == "set" and item.tokens[1:2] in (("user",), ("group",))
                   for item in tree.matching("snmp-server"))
    if step.section == "inheritance":
        return bool(tree.inheritance)
    return True


# A complete snapshot read in a session whose full role the device reports, with a readable
# software version and the documented end of the output, proves the defaults the device does not print.
NXOS_FULL_ROLES = frozenset({"network-admin", "vdc-admin"})
NXOS_VERSION = re.compile(r"[0-9]+\.[0-9]+\([0-9A-Za-z.]+\)\S*")
EOS_DEVICE = re.compile(r"! device: \S+ \(.*\bEOS-[0-9]+\.[0-9]+\.[0-9]+.*\)")
JUNOS_VERSION = re.compile(r"[0-9]+\.[0-9]+[A-Z][0-9][0-9A-Za-z.-]*")
JUNOS_AUTHORIZATION = re.compile(r"Current user: '([^']*)' class '([^']*)'")
# The last hierarchy of a Junos switch configuration; its own last lines are not proven.
JUNOS_LAST_SECTION = "vlans"
# The observed Nexus 9000v footer includes boot and OSPF records after line vty.
# Whitespace after an arbitrary stanza is insufficient: it also occurs inside the dump.
NXOS_END = re.compile(
    r"^line vty[ \t]*\n(?:[ \t]+[^\n]*\n|\n)*"
    r"boot nxos \S+[ \t]*\n(?:[ \t]*\n)*"
    r"router ospf \S+[ \t]*\n[ \t]+router-id (?:[0-9]{1,3}\.){3}[0-9]{1,3}[ \t]*"
    r"\n(?:[ \t]*\n){3,}\Z", re.M,
)


def _session_full(platform, answers, login):
    """Whether the device reports a full role for the session that read the snapshot."""
    answer = answers.get("session role", "")
    if platform == "arista-eos":
        try:
            sessions = json.loads(answer)
        except (ValueError, RecursionError):
            return False
        vtys = sessions.get("vtys") if isinstance(sessions, dict) else None
        if not isinstance(vtys, dict) or not all(isinstance(row, dict) for row in vtys.values()):
            return False
        matching = [row for row in vtys.values() if row.get("username") == login]
        if len(matching) != 1:
            return False
        row = matching[0]
        return (row.get("service") == "sshd" and row.get("state") == "established"
                and row.get("role") == "network-admin")
    if platform == "juniper-junos":
        found = JUNOS_AUTHORIZATION.match(answer.lstrip())
        return found is not None and found.group(1).strip() == login and found.group(2) == "super-user"
    user, records = None, []
    for line in answer.splitlines():
        line = line.strip()
        if line.startswith("user:"):
            user = line[len("user:"):].strip()
            if user == login:
                records.append([])
        elif user == login:
            records[-1].append(line)
    if len(records) != 1 or any("remote" in line.lower() for line in records[0]):
        return False
    roles = [line[len("roles:"):].split() for line in records[0] if line.startswith("roles:")]
    return len(roles) == 1 and bool(NXOS_FULL_ROLES.intersection(roles[0]))


def _documented_end(platform, tree, text):
    if platform == "juniper-junos":
        lines = [line.strip() for line in text.split("\n")]
        last = next((line for line in reversed(lines)
                     if line and not line.startswith("##") and not l1_junos.SCOPE.fullmatch(line)), "")
        return last.split()[:2] in (["set", JUNOS_LAST_SECTION], ["deactivate", JUNOS_LAST_SECTION])
    return True  # NX-OS and EOS endings are checked at collection.


def _verified_exec(platform, tree, text, login, answers):
    if not isinstance(login, str) or not login:
        return False
    if platform == "juniper-junos":
        version = [item.tokens[1:] for item in tree.matching("version")]
        known = (not tree.hidden and not tree.denied and tree.malformed is None
                 and len(version) == 1 and len(version[0]) == 1 and JUNOS_VERSION.fullmatch(version[0][0]))
    elif platform == "cisco-nxos":
        version = [item for item in tree.matching("version") if item.mode == "set" and not item.parents]
        # NX-OS 9.3 defaults to local authentication. A local account record
        # cannot prove the session role when authentication or command authorization is overridden.
        local_login = {
            ("aaa", "authentication", "login", "default", "local"),
            ("aaa", "authentication", "login", "default", "fallback", "error", "local"),
        }
        local = all(item.tokens in local_login and item.mode == "set"
                    for item in tree.matching("aaa") if item.tokens[1:2] in (("authentication",), ("authorization",)))
        known = (local and len(version) == 1 and len(version[0].tokens) > 1
                 and NXOS_VERSION.fullmatch(version[0].tokens[1]))
    elif platform == "arista-eos":
        head = text.lstrip("\n \t").removeprefix("> show running-config\n").splitlines()[1:2]
        known = bool(head) and EOS_DEVICE.fullmatch(head[0].rstrip()) is not None
    else:
        return False
    return bool(known) and _documented_end(platform, tree, text) and _session_full(platform, answers, login)


def _section_visibility(platform, tree, auxiliary, answers, text="", login=None):
    present = SectionVisibility(VISIBLE, "content")
    verified = SectionVisibility(VISIBLE, "verified-profile")
    sections = dict.fromkeys(tree.sections, present)
    if platform == "cisco-ios":
        privilege = answers.get("privilege", "")
        view = answers.get("cli view", "")
        if l1_cli.ios_full_privilege(privilege, view):
            sections.update(dict.fromkeys(l1_cli.SECTIONS - sections.keys(), verified))
    elif _verified_exec(platform, tree, text, login, answers):
        families = l1_junos.SECTIONS if platform == "juniper-junos" else l1_cli.SECTIONS
        sections = dict.fromkeys(families | tree.sections, verified)
        if platform == "juniper-junos":
            sections[JUNOS_LAST_SECTION] = present
    if platform == "juniper-junos":
        sections.update(dict.fromkeys(tree.inheritance, SectionVisibility(UNPROVEN, "inheritance-unresolved")))
        sections.update(dict.fromkeys(tree.hidden, SectionVisibility(HIDDEN, "access-denied")))
    sections.update(auxiliary)
    return sections


def _exec_identity(platform, inventory_platform, tree, text):
    # A shared catalog name alone cannot distinguish IOS from XE or Junos from ELS.
    spec = MANIFEST.get(inventory_platform)
    if spec is None and inventory_platform == platform:
        aliases = platforms.PLATFORMS[platform].aliases
        spec = MANIFEST.get(aliases[0]) if len(aliases) == 1 else None
    if spec is None or spec.auditor != platform:
        return None
    if platform == "arista-eos":
        header = text.lstrip("\n \t").removeprefix("> show running-config\n").splitlines()[1:2]
        if header and EOS_DEVICE.fullmatch(header[0].rstrip()):
            found = re.fullmatch(r"! device: \S+ \(([A-Za-z0-9._-]+), EOS-([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9]*)(?:-.*)?\)", header[0].rstrip())
            if found:
                return device_identity(spec.os, found[2], found[1])
        return device_identity(spec.os)
    versions = [item.tokens[1] for item in tree.matching("version") if len(item.tokens) > 1
                and (platform == "juniper-junos" or (item.mode == "set" and not item.parents))]
    version = versions[0] if len(versions) == 1 and re.fullmatch(r"[0-9][A-Za-z0-9_.()+:-]{0,95}", versions[0]) else None
    return device_identity(spec.os, version)


def _collect_exec(device, platform, inventory_platform, steps, source, login, clock, execute):
    parser = platforms.PLATFORMS[platform].parser
    events, auxiliary, answers = [], {}, {}
    tree = None
    for step in steps:
        if not step.snapshot and not _run_auxiliary(step, platform, tree, answers):
            continue
        started = moment(clock)
        data, answer, reason = read_exec(execute, step.command,
                                          configuration=step.snapshot or step.section == "inheritance")
        if not reason and step.snapshot:
            parsed = parser.parse(answer)
            if not _frame(platform, answer, parsed):
                reason = "truncated"
            elif platform == "cisco-nxos" and NXOS_END.search(answer) is None:
                reason = "unknown-end-format"
            else:
                tree, text = parsed, answer
        if not reason and step.section == "inheritance":
            inherited = parser.parse(answer)
            if not _frame(platform, answer, inherited):
                reason = "truncated"
            else:
                tree = l1_junos.with_inheritance(tree, inherited)
        event = finished(device, "%s %s" % (source, step.command), started, clock,
                          hashlib.sha256(data).hexdigest(), len(data),
                          OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH)
        events.append(event)
        if step.snapshot:
            if reason in ("pager", "truncated", "unknown-end-format"):
                snapshot = incomplete_ssh(device, platform, inventory_platform, source, login, reason, event)
                return snapshot, tuple(events)
            if reason:
                raise CollectError("%s: %s" % (step.command, reason), event, events)
            collected_at = event.finished_at
        else:
            if not reason:
                answers[step.section] = answer
            auxiliary[step.section] = _auxiliary_visibility(reason)
    sections = _section_visibility(platform, tree, auxiliary, answers, text, login)
    identity = _exec_identity(platform, inventory_platform, tree, text)
    metadata = SnapshotMetadata(inventory_platform, sections, answers, complete=True, tree=tree, identity=identity)
    body = text.encode("utf-8")
    return Snapshot(device, platform, CHANNEL_SSH, source, hashlib.sha256(body).hexdigest(),
                    len(body), collected_at, login, text, metadata), tuple(events)


SECTION_PARSERS = {
    "cisco-ios": l1_cli.parse,
    "cisco-nxos": l1_cli.parse,
    "arista-eos": l1_cli.parse,
    "juniper-junos": l1_junos.parse,
    PLATFORM_LINUX: l1_linux.parse,
    PLATFORM_FABRIC_ENGINE: l1_fabric_engine.parse,
    PLATFORM_RUCKUS: l1_ruckus.parse,
}
SECTION_HEADERS = {
    PLATFORM_FORTIOS: capability("section_header", PLATFORM_FORTIOS),
    PLATFORM_EXOS: exos_collect.SECTION_HEADER,
    PLATFORM_FORTIADC: capability("section_header", PLATFORM_FORTIADC),
}
SECTION_PLATFORMS = (*SECTION_PARSERS, *SECTION_HEADERS)


def _checked_header(value) -> tuple:
    header = SECTION_HEADERS.get(value) if isinstance(value, str) else None
    if header is None:
        raise CollectError(
            "the completeness check knows a section header for %s, got platform %s"
            % (", ".join(SECTION_PLATFORMS), type(value).__name__)
        )
    return header


def unterminated_line(text, platform):
    if platform in EXEC_PLATFORMS:
        tree = SECTION_PARSERS[platform](text)
        return tree.malformed if platform == "juniper-junos" else tree.unterminated
    if platform in (PLATFORM_FORTIOS, PLATFORM_FORTIADC):
        return plugin_call("fortios_unterminated_line", platform, dict(text=text))
    return None


@converting()
def missing_sections(text, required_sections, platform) -> tuple:
    if not isinstance(text, str):
        raise CollectError("text must be a string, got %s" % ("None" if text is None else type(text).__name__))
    parser = SECTION_PARSERS.get(platform) if isinstance(platform, str) else None
    if parser is not None:
        sections = parser(text).sections
        return tuple(dict.fromkeys(name for name in required_sections if name not in sections))
    prefix, suffix = _checked_header(platform)
    if platform in (PLATFORM_FORTIOS, PLATFORM_FORTIADC):
        return plugin_call("fortios_missing_sections", platform,
                           dict(text=text, required_sections=required_sections, platform=platform))
    return completeness.missing_by_header(exos_collect.statements(text), required_sections, platform, prefix, suffix)


completeness_finding = converting()(completeness.completeness_finding)


# Only a process that imports collection supplies device services to the plugin.
bind_collection(ssh_collection)
