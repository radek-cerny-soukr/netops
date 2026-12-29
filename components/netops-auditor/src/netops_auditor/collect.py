from __future__ import annotations

import hashlib
import types

from netops_core import completeness, ssh, ssh_collection  # noqa: F401 (ssh: the transport under collect.ssh)
from netops_core import transport_rest as rest, transport_ssh
from netops_core.completeness import COMPLETENESS_SECTION, auxiliary_visibility as _auxiliary_visibility  # noqa: F401
from netops_core.ssh_collection import (
    CHANNEL_FILE, CHANNEL_SSH, EMPTY_SHA256, OUTCOME_FAILED, OUTCOME_OK, Snapshot,
    finished, moment, ssh_failure, ssh_source,
)
from netops_core.transport_ssh import SSH_MAX_RESPONSE_BYTES, SSH_TIMEOUT_SECONDS

from . import platforms
from .collect_exec import EXEC_PLATFORMS, FAMILY, _collect_exec, family_cisco, unterminated  # noqa: F401
from .platforms import SSHStep  # noqa: F401 (the step type under collect.SSHStep)
from .inputs import InputError, read_regular
from .plugin_host import (
    CollectError, bind_collection, capability, converting, family_layer, lx_layer, plugin_call, ru_layer, xt_layer,
)
from .plugin_host import host as _host_services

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

# What differs by vendor in this collector: the module of the plugin that serves the platform. None for a family
# without a plugin (collect_exec). Every name of a module is optional; the shared answer holds without it.
COLLECT_ROLE = {platform: family_layer(platform, "audit.collect_role") for platform in platforms.PLATFORMS}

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


def _own(platform, name):
    """What the plugin of the platform has under the name in its collect_role module; None without it."""
    return getattr(COLLECT_ROLE.get(platform), name, None)


@converting()
def collect_file(device, platform, source, profile, now=None) -> tuple:
    rest.checked_text("device", device)
    rest.checked_text("platform", platform)
    rest.checked_text("source", source)
    rest.checked_text("profile", profile)
    clock = rest.clock(now)
    started_at = moment(clock)
    normalized = _own(platform, "normalized")

    def failed(digest, size):
        return finished(device, source, started_at, clock, digest, size, OUTCOME_FAILED)

    try:
        data = read_regular(source, MAX_SNAPSHOT_BYTES)
    except OSError as error:
        raise CollectError(
            "cannot read snapshot: %s" % error,
            failed(EMPTY_SHA256, 0),
        )
    except InputError as error:
        raise CollectError(
            "cannot read snapshot %s: %s" % (source, error),
            failed(EMPTY_SHA256, 0),
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CollectError(
            "snapshot is not valid UTF-8 (%s): %s" % (source, error.reason),
            # A family that normalizes its file says nothing about the content of a file it cannot read.
            failed(hashlib.sha256(data).hexdigest(), len(data)) if normalized is None else failed(EMPTY_SHA256, 0),
        )
    if normalized is not None:
        text = normalized(text, failed)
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


SSH_STEPS = {
    PLATFORM_FORTIOS: capability("ssh_steps", PLATFORM_FORTIOS),
    PLATFORM_EXOS: exos_collect.SSH_STEPS,
    **(family_cisco.SSH_STEPS if family_cisco is not None else {}),
    **platforms.eos_audit.SSH_STEPS,
    # The FortiADC steps live in the mandatory fortiadc_audit module (identity, then the export).
    PLATFORM_FORTIADC: (),
    # The FortiSwitch steps live in fortiswitch_audit (one session on the FortiLink controller).
    PLATFORM_FORTISWITCH: (),
    PLATFORM_FABRIC_ENGINE: (),
    PLATFORM_RUCKUS: (),
    **platforms.junos_audit.SSH_STEPS,
    PLATFORM_LINUX: linux_collect.SSH_STEPS,
}


@converting()
def check_delegated_target(record, section, credential) -> None:
    """Delegation uses fixed SSH commands and a directly enrolled key."""
    platform = platforms.catalog_key(record.platform)
    own = _own(platform, "delegated_target")
    if own is not None:
        allowed = own(platform, record, section, credential, CHANNEL_SSH, plugin_call)
    else:
        allowed = (platform in (_own(platform, "DELEGATED") or ()) and section.channel == CHANNEL_SSH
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
    request = types.SimpleNamespace(
        address=address, port=port, credential=credential, host_key_fingerprint=host_key_fingerprint,
        legacy_ssh=legacy_ssh, timeout=timeout, run=run, keyscan=keyscan, now=now, host_key=host_key, session=session,
        inventory_platform=inventory_platform, max_response_bytes=max_response_bytes, exos_intent=exos_intent,
        fortiadc_tls_fingerprint=fortiadc_tls_fingerprint, before_open=before_open, delegated=delegated,
        fortilink=fortilink,
    )
    query = _own(platform, "ssh_query")
    if query is not None:
        return _plugin_query(platform, "collect_ssh", device,
                             **query(platform, request, platforms.has_collector, FORTIADC_MODULE_REQUIRED))
    own_collect = _own(platform, "collect_ssh")
    if own_collect is not None:
        return own_collect(platform, device, request, _host_services)
    options, own_channel = _own(platform, "channel_options"), _own(platform, "collect_channel")
    with ssh_collection.open_channel(
        device, inventory_platform or platform, address, port, credential, host_key_fingerprint, steps[0].command,
        legacy_ssh_profile=legacy_ssh, timeout=timeout, max_response_bytes=max_response_bytes, run=run,
        keyscan=keyscan, now=now, separate_log=True, **(options(request) if options is not None else {}),
    ) as opened:
        reading = opened.source, opened.login, opened.clock, opened.execute
        if own_channel is not None:
            return own_channel(device, inventory_platform or platform, steps, *reading)
        return _collect_exec(device, platform, inventory_platform or platform, steps, *reading)


SECTION_PARSERS = {
    **{platform: platforms.PLATFORMS[platform].parser.parse for platform in FAMILY},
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
    if platform in FAMILY:
        return unterminated(platform, SECTION_PARSERS[platform](text))
    own = _own(platform, "unterminated_line")
    return None if own is None else own(platform, text, plugin_call)


@converting()
def missing_sections(text, required_sections, platform) -> tuple:
    if not isinstance(text, str):
        raise CollectError("text must be a string, got %s" % ("None" if text is None else type(text).__name__))
    parser = SECTION_PARSERS.get(platform) if isinstance(platform, str) else None
    if parser is not None:
        sections = parser(text).sections
        return tuple(dict.fromkeys(name for name in required_sections if name not in sections))
    prefix, suffix = _checked_header(platform)
    own = _own(platform, "missing_sections")
    if own is not None:
        return own(platform, text, required_sections, plugin_call)
    statements = _own(platform, "statements")(text)
    return completeness.missing_by_header(statements, required_sections, platform, prefix, suffix)


completeness_finding = converting()(completeness.completeness_finding)


# Only a process that imports collection supplies device services to the plugin.
bind_collection(ssh_collection)
