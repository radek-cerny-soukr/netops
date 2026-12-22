"""Fixed, pinned ACLI read plan for Fabric Engine audits."""
import hashlib
import re
import time

from netops_core.api import CollectError
from netops_core.completeness import auxiliary_visibility as _auxiliary_visibility
from netops_core.config.audit_policy import FABRIC_ENGINE_ROLES
from netops_core.domain_schema import VISIBLE, SectionVisibility
from netops_core.platforms import device_identity
from netops_core import firmware_warnings
from netops_core import hostkey, ssh
from netops_core.rules import SnapshotMetadata
from netops_core.session import SessionError

from . import l1_fabric_engine
from ..identity import fabric_engine, fabric_engine_ssh

RUNNING = "show running-config | no-more"
VERBOSE = "show running-config verbose | no-more"
NTP = "show ntp"
VIST = "show virtual-ist"
ACCESS_POLICY = "show access-policy"
DENIED = re.compile(
    rb"\s*(?:\^[ \t]*\r?\n[ \t]*)?(?:%[ \t]*)?"
    rb"(?:access denied|permission denied|not authorized|authorization failed)\b[^\r\n]*\s*",
    re.I,
)


def _result_reason(result):
    if DENIED.fullmatch(result.stdout):
        return "permission-denied"
    if result.refusal:
        return "command-rejected"
    if not result.complete:
        return "truncated"
    if result.rc:
        return "transport-error"
    return ""


def collect_fabric_engine(device, target, credential, timeout, budget, clock, authorize, delegated, inventory_platform,
                          collect, platform):
    """The Auditor passes its collection services (`collect`, the group of netops_core.host.AuditorHost) and its
    platform key at call time; a failed collection is an api.CollectError (the Auditor converts it)."""
    CHANNEL_SSH, EMPTY_SHA256, OUTCOME_FAILED, OUTCOME_OK = (
        collect.CHANNEL_SSH, collect.EMPTY_SHA256, collect.OUTCOME_FAILED, collect.OUTCOME_OK)
    Snapshot, _finished, _moment = collect.Snapshot, collect.finished, collect.moment
    _ssh_failure, _ssh_source = collect.ssh_failure, collect.ssh_source
    source = _ssh_source(credential.login, target.address, target.port)
    events = []
    sections = {}
    auxiliary = {}
    deadline = time.monotonic() + timeout
    phase = "login"
    settled = None
    observed = None  # the identity of the software read; a snapshot before that read has none
    started = _moment(clock)

    def event(command, began, data, reason):
        result = _finished(device, f"{source} {command}", began, clock, hashlib.sha256(data).hexdigest(),
                           len(data), OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH)
        events.append(result)
        return result

    def request(command, section, *, required=False):
        nonlocal budget
        began = _moment(clock)
        data = b""
        reason = ""
        if time.monotonic() >= deadline:
            reason = "timeout"
        elif not budget:
            reason = "output-limit"
        else:
            try:
                reply = shell.run(command)
                data = reply.stdout
                if len(data) > budget:
                    data, budget, reason = b"", 0, "output-limit"
                else:
                    budget -= len(data)
                    reason = _result_reason(reply)
                    if time.monotonic() >= deadline and not reason:
                        reason = "timeout"
            except (SessionError, ssh.SshError) as error:
                reason = "truncated" if getattr(error, "code", None) == "incomplete_output" else _ssh_failure(error)
        answer = ""
        if not reason:
            try:
                answer = data.decode("utf-8")
            except UnicodeDecodeError:
                reason = "invalid-utf8"
            if required and not answer.strip() and not reason:
                reason = "truncated"
        sections[section] = _auxiliary_visibility(reason)
        return answer if not reason else "", event(command, began, data, reason), reason

    def snapshot(text, read_event=None, tree=None, reason=""):
        nonlocal phase, started, settled
        metadata = SnapshotMetadata(inventory_platform, sections, auxiliary, identity=observed,
                                              complete=tree is not None, integrity_reason=reason, tree=tree)
        digest = read_event.response_sha256 if read_event else EMPTY_SHA256
        size = read_event.response_bytes if read_event else 0
        finished = read_event.finished_at if read_event else _moment(clock)
        settled = Snapshot(device, platform, CHANNEL_SSH, source, digest, size, finished,
                           credential.login, text, metadata), tuple(events)
        phase, started = "logout", _moment(clock)
        return settled

    if authorize is not None:
        authorize()
    try:
        with fabric_engine_ssh.open_session(
            target, credential, timeout_seconds=min(timeout, 30),
            connect_timeout_seconds=min(timeout, 20), idle_timeout_seconds=min(timeout, 15),
            capture_max_bytes=budget,
        ) as shell:
            description, _, reason = request(fabric_engine.SYS_INFO, "identity", required=True)
            identity = fabric_engine.identity(description)
            if identity is None:
                cause = reason or "identity-mismatch"
                raise CollectError(f"{source}: Fabric Engine identity unverified ({cause})",
                                   events[-1], events)
            software, _, _ = request(fabric_engine.SOFTWARE, "software")
            identity = fabric_engine.identity(description, software) or identity
            observed = device_identity(fabric_engine.PLATFORM, identity.version, identity.model, build=identity.build)
            firmware_warnings.observe_fabric_engine(device, identity)
            auxiliary["identity"] = {
                "model": identity.model, "version": identity.version,
                "build": identity.build, "firmware_support": identity.firmware_support(),
            }
            phase, started = "enable", _moment(clock)
            shell.enable()
            # This transitions the current ACLI session only. It never supplies another credential.
            event(phase, started, b"", "")
            cli, _, _ = request(fabric_engine.CLI_INFO, "CLI role")
            flags, _, why = request(fabric_engine.BOOT_FLAGS, "security mode")
            verbose_read = None
            if why == "command-rejected":
                # ro cannot read the boot flags; the verbose running configuration prints the
                # flag and is reused below for the defaults.
                verbose_read = request(VERBOSE, "security mode", required=True)
                flags = verbose_read[0]
            try:
                account_command = fabric_engine.account_query(credential.login)
            except ValueError:
                accounts = ""
            else:
                accounts, _, _ = request(account_command, "account")
            caps = fabric_engine.capabilities(cli, flags, login=credential.login, accounts=accounts)
            auxiliary["identity"].update(role=caps.role, security_mode=caps.security_mode,
                                         mode=shell.prompt.mode)
            if (caps.security_mode not in ("classic", "unknown")
                    or caps.role is not None and caps.role not in FABRIC_ENGINE_ROLES):
                return snapshot("", reason="platform-not-supported")
            if delegated and caps.role != "ro":
                raise CollectError(f"{source}: delegated Fabric Engine collection requires a verified ro role",
                                   events[-1], events)
            if caps.role is None:
                return snapshot("", reason="visibility-unproven")

            text, read_event, reason = request(RUNNING, "snapshot", required=True)
            if reason:
                return snapshot("", read_event, reason=reason)
            verified = caps.security_mode == "classic"
            profile = (identity.model, identity.build) in l1_fabric_engine.DEFAULT_BUILDS
            defaults = l1_fabric_engine.VM_DEFAULTS if verified and profile else {}
            tree = l1_fabric_engine.parse(text, verified=verified, defaults=defaults)
            if not tree.snapshot.complete:
                return snapshot("", read_event, reason="truncated")
            if verified:
                if verbose_read is None:
                    verbose_read = request(VERBOSE, "defaults", required=True)
                else:
                    sections["defaults"] = sections["security mode"]
                verbose, _, why = verbose_read
                if not why:
                    verbose_tree = l1_fabric_engine.parse(verbose, origin="running-verbose")
                    if verbose_tree.snapshot.complete:
                        tree = l1_fabric_engine.with_defaults(tree, verbose_tree)
                    else:
                        sections["defaults"] = _auxiliary_visibility("truncated")
            for command, section in ((NTP, "ntp status"), (VIST, "vIST status"),
                                     (ACCESS_POLICY, "access policy")):
                answer, _, why = request(command, section)
                if not why:
                    state = (l1_fabric_engine.access_policy(answer) if command == ACCESS_POLICY
                             else l1_fabric_engine.operational_state(section, answer))
                    if state is None:
                        sections[section] = _auxiliary_visibility("truncated")
                    else:
                        auxiliary[section] = state
            for name in l1_fabric_engine.SECTIONS:
                if tree.section(name) is not None or tree.complete(name):
                    sections[name] = SectionVisibility(
                        VISIBLE, "verified-profile" if tree.complete(name) else "content")
            snapshot(text, read_event, tree)
        return settled
    except (SessionError, ssh.SshError, hostkey.HostKeyError) as error:
        if isinstance(error, hostkey.HostKeyError):
            reason = "host-key-pin"
        else:
            reason = {"host_key": "host-key-mismatch", "enable_auth_required": "permission-denied",
                      "enable_refused": "command-rejected"}.get(getattr(error, "code", None))
            reason = reason or _ssh_failure(error)
        failure = event(phase, started, b"", reason)
        if phase == "logout" and settled is not None:
            return settled[0], tuple(events)
        if phase == "enable":
            return snapshot("", failure, reason=reason)
        raise CollectError(f"{source} {phase}: {reason}", failure, events) from None
