"""Switch Engine (EXOS) steps of the Auditor's SSH collector: the fixed read sequence, the proof of the end of the
dump (snapshot metadata), the read-only readbacks of the audit intent and the statement split of the completeness
check.

The Auditor's collector (collect.collect_ssh, collect.missing_sections) reaches this module through the registry
(xt_layer("audit.exos_collect")) and passes its platform key and its collection services (`collect`, the group of
netops_core.host.AuditorHost) at call time; a failed statement split is an api.CollectError (the Auditor converts
it).
"""
from dataclasses import replace
import hashlib
import re

from netops_core.api import CollectError, Family
from netops_core.completeness import auxiliary_visibility as _auxiliary_visibility
from netops_core.domain_schema import VISIBLE, SectionVisibility, SSHStep
from netops_core.identity import image_banners
from netops_core.platforms import device_identity
from netops_core.port_protection import EXOS_PORT
from netops_core.rules import SnapshotMetadata

from . import exos_readback as _exos_readback, l1_exos as _l1_exos
from ..identity import exos_config as _exos_config, firmware_extreme

# The layer modules the steps read, under the names the collector bound them by.
exos_config, exos_readback, l1_exos = _exos_config, _exos_readback, _l1_exos

# The read sequence of the collector: the snapshot (prompt-cleaned), the version and the model when the version does
# not name it.
SSH_STEPS = (
    SSHStep(command="show configuration", snapshot=True, prompt=True),
    SSHStep("show version", section="version"),
    SSHStep("show switch", section="model"),
)


def configuration_header(first):
    """Recognize the configuration frames accepted by the shared exec reader."""
    return first.startswith(("Building configuration", "!", "set ", "## ", "inactive:"))


def include_step(step, answers):
    """Only ask for the model when a single release is known and the version did not name the model."""
    if step.section != "model":
        return True
    version = answers.get("version", "")
    releases = {banner.number for banner in image_banners(Family.EXTREME, version) if banner.number}
    return len(releases) == 1 and not MODEL.search(version)


def _read_only_refusal(status, data):
    # The login banner on stderr is separate from the device reply.
    if status == 254 and data.strip() == b"This user does not have permissions for this command.":
        return "permission-denied"
    return ""


def snapshot_refusal(intent):
    """Only operational readbacks can continue after a refused dump."""
    if intent.get("compare_saved") is True or exos_readback.poe_ports(intent):
        return _read_only_refusal
    return None


def snapshot_metadata(snapshot, answers, visibility, metadata, readbacks):
    """Use the role's metadata reader, including Admin's cached identity, for a successful dump."""
    auxiliary = {}
    if snapshot.metadata is not None:
        if snapshot.metadata.integrity_reason == "permission-denied":
            readbacks(auxiliary)
        return replace(snapshot.metadata, sections=visibility, auxiliary=auxiliary)
    found = metadata(snapshot.text, answers)
    if found.complete:
        readbacks(auxiliary)
    return replace(found, sections={**found.sections, **visibility}, auxiliary=auxiliary)


def _exos_readbacks(device, source, clock, execute, intent, answers, visibility, auxiliary, events, collect):
    CHANNEL_SSH, OUTCOME_FAILED, OUTCOME_OK = collect.CHANNEL_SSH, collect.OUTCOME_FAILED, collect.OUTCOME_OK
    finished, moment, _read_exec = collect.finished, collect.moment, collect.read_exec

    def capture(command, decode):
        started = moment(clock)
        data, answer, reason = _read_exec(execute, command, clean_stderr=True)
        value = None
        if not reason:
            value = decode(answer)
            if value is None:
                reason = "truncated"
        events.append(finished(device, f"{source} {command}", started, clock, hashlib.sha256(data).hexdigest(),
                                len(data), OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH))
        return value, reason

    def read(section, command, decode, values=auxiliary):
        value, reason = capture(command, decode)
        if not reason:
            values[section] = value
        visibility[section] = _auxiliary_visibility(reason)

    if intent.get("compare_saved") is True:
        if "model" not in visibility:
            read("model", "show switch", str, answers)
        config = exos_readback.selected_config(answers.get("model", ""))
        if config is None:
            visibility[exos_readback.SAVED] = visibility.get("model", _auxiliary_visibility("truncated"))
            if visibility[exos_readback.SAVED].state == VISIBLE:
                visibility[exos_readback.SAVED] = _auxiliary_visibility("truncated")
        else:
            read(exos_readback.SAVED, exos_config.counted_comparison_command(config),
                 lambda answer: exos_readback.saved_diff(answer, config))
    ports = [port for port in exos_readback.poe_ports(intent) if re.fullmatch(EXOS_PORT, port)]
    for port in sorted(ports)[:32]:
        read(exos_readback.poe_section(port), f"show inline-power info detail ports {port}",
             lambda answer: exos_readback.poe_admin_state(answer, port))


_EXOS_TERMINAL_MODULES = {
    "X435-8P-4S": "upm",
    "X440G2-12P-10G4": "vpex",
    # X670G2-48x-4q, ExtremeXOS 31.7.1.4-patch1-56: the live dump ends with the vpex header like X440-G2.
    "X670G2-48X-4Q": "vpex",
    "EXOS-VM": "vpex",
    # Universal hardware with Switch Engine 33.7.1.6-patch1-32: the 5320 dump ends with vpex, the 4220 dump with vsm.
    "5320-48T-8XE-SWITCHENGINE": "vpex",
    "4220-12P-4X-SWITCHENGINE": "vsm",
}


def model_without_known_end(answers):
    """The System Type of show switch when _EXOS_TERMINAL_MODULES does not know the last module of its dump; None for a
    known model and for an answer that names no single model."""
    names = set(_SYSTEM_TYPE.findall(answers.get("model", "")))
    model = names.pop() if len(names) == 1 else None
    return None if model is None or model.upper() in _EXOS_TERMINAL_MODULES else model


def _exos_metadata(text, answers, collect, platform):
    """A terminal module header proves that the preceding modules were printed to their ends."""
    PAGER, DENIED, PLATFORM_EXOS = collect.PAGER, collect.DENIED, platform
    if PAGER.search(text):
        return SnapshotMetadata(PLATFORM_EXOS, integrity_reason="pager")
    incomplete = SnapshotMetadata(PLATFORM_EXOS, integrity_reason="truncated")
    if not text.endswith("\n") or re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text):
        return incomplete
    try:
        tree = l1_exos.parse(text)
    except l1_exos.ParseError:
        return incomplete
    if (tree.unterminated_upm or tree.modules[:1] != ("devmgr",)
            or any(command.module == l1_exos.NO_MODULE for command in tree.commands)
            or any(EXOS_ERROR.match(command.text) or DENIED.match(command.text) for command in tree.active)):
        return incomplete
    version = answers.get("version", "")
    unknown_end = SnapshotMetadata(PLATFORM_EXOS, integrity_reason="unknown-end-format")
    # exactly one release number (33.7.1.6) in the image banners, read through the Core identity interface
    if len({banner.number for banner in image_banners(Family.EXTREME, version) if banner.number}) != 1:
        return unknown_end
    names = EXOS_MODEL.findall(version) or EXOS_MODEL.findall(answers.get("model", ""))
    if len({model.upper() for model in names}) != 1:
        return unknown_end
    last_module = _EXOS_TERMINAL_MODULES.get(names[0].upper())
    if last_module is None:
        return unknown_end
    if tree.last_module != last_module:
        return incomplete
    finished = (module for module in tree.modules if module != last_module)
    sections = dict.fromkeys(finished, SectionVisibility(VISIBLE, "verified-profile"))
    identity = device_identity(PLATFORM_EXOS, firmware_extreme.exos_version(version), names[0])
    return SnapshotMetadata(PLATFORM_EXOS, sections, complete=True, tree=tree, identity=identity)


EXOS_ERROR = re.compile(r"^(?:Error:|%|\^)")
EXOS_MODEL = re.compile(r"^(?:System Type|Model|Switch)[ \t]*:[ \t]*(EXOS-VM|X[0-9][A-Z0-9]*-[A-Z0-9-]+|[0-9]{4}[A-Z]{0,2}-[A-Z0-9-]+-SwitchEngine)(?=[ \t]|$)",
                        re.M | re.I)
# Any model of a complete System Type line, also one outside EXOS_MODEL; a stack adds (Stack).
_SYSTEM_TYPE = re.compile(r"^System Type:[ \t]*(\S+)(?:[ \t]+\(Stack\))?[ \t]*\r?\n", re.M | re.I)
# The section header of the completeness check (collect.SECTION_HEADERS).
SECTION_HEADER = ("# Module ", " configuration.")


def _exos_statements(text) -> list:
    try:
        configuration = l1_exos.parse(text)
    except l1_exos.ParseError as error:
        raise CollectError("the snapshot cannot be split into statements: %s" % error) from None
    inside = {number for first, last in configuration.upm_bodies for number in range(first, last + 1)}
    return [line for number, line in enumerate(l1_exos.split_lines(text), 1) if number not in inside]


# The names the collector calls (collect._collect_ssh_steps and collect.missing_sections).
MODEL = EXOS_MODEL
metadata = _exos_metadata
readbacks = _exos_readbacks
statements = _exos_statements
