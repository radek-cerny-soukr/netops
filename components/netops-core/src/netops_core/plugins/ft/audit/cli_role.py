"""What the Fortinet platforms add to the `run` and `collect` commands of the Auditor.

The shared order of both commands is in the role (`netops_auditor.cli`), which asks here at its steps. `platform` is
the catalogue key: fortios, fortiadc or fortiswitch. A refusal is an :class:`netops_core.api.PluginError`; the role
reports its text."""
from __future__ import annotations

import hashlib

from netops_core import formats
from netops_core.api import PluginError
from netops_core.domain_schema import VISIBLE

from . import checks_fortiadc, fortiadc_audit, l1_fortiswitch

PLATFORM_FORTIADC = "fortiadc"
PLATFORM_FORTISWITCH = "fortiswitch"

# run --snapshot-meta: the snapshot has a metadata file.
snapshot_context = frozenset({PLATFORM_FORTIADC})
# run --serial: the file is the configuration of the controller and the option names the audited switch.
needs_serial = frozenset({PLATFORM_FORTISWITCH})
# An incomplete read keeps its captured bytes.
raw_when_incomplete = frozenset({PLATFORM_FORTIADC})
# The policy is evaluated over the tree of the collection.
tree_policy = frozenset({PLATFORM_FORTIADC})
# The sections are the steps of the collection, not the sections of a configuration parser.
collected_sections = frozenset({PLATFORM_FORTISWITCH})


def context(platform, path, policy, digest):
    """The policy with the context of a stored FortiADC snapshot (--snapshot-meta)."""
    loaded = None
    if path:
        try:
            loaded = checks_fortiadc.load_context(path=path, text_sha256=digest)
        except checks_fortiadc.ContextError as error:
            raise PluginError("snapshot metadata %s: %s" % (path, error)) from None
    return checks_fortiadc.attach(policy=policy, context=loaded)


def live_context(platform, policy, metadata):
    """The policy with the context of a live FortiADC collection."""
    if platform != PLATFORM_FORTIADC:
        return policy
    live = metadata.audit_context if metadata is not None else None
    return checks_fortiadc.attach(policy=policy, context=live)


def optional(platform, rule_id, reason, policy):
    """Whether the rule has only an optional source: the certificates of FortiADC without a policy for them."""
    return (rule_id == checks_fortiadc.CERTIFICATE_RULE
            and reason == checks_fortiadc.CERTIFICATE_UNAVAILABLE
            and checks_fortiadc.CERTIFICATE_WARNING_FIELD not in (policy or {}))


def normalized(platform, text, digest, serial):
    """The audited text of the file and its digest: a FortiSwitch is a part of its controller's configuration."""
    if platform == PLATFORM_FORTISWITCH:
        text = _fortiswitch_offline(text, serial)
        digest = hashlib.sha256(text.encode("ascii")).hexdigest()
    return text, digest


def _fortiswitch_offline(text, serial) -> str:
    """The typed snapshot of one switch from its controller's configuration file (no operational state)."""
    try:
        snapshot = l1_fortiswitch.offline(text, serial)
    except formats.ParseError as error:
        raise PluginError("cannot parse configuration: %s" % error) from None
    if snapshot.gap("switch.serial") == "switch-not-managed":
        raise PluginError("the configuration manages no switch %s (switch-not-managed); no audit was recorded" % serial)
    return snapshot.text()


def collect_options(platform, record, section):
    """The options of the SSH collection that only these platforms take."""
    options = {}
    if platform == PLATFORM_FORTISWITCH:
        options["fortilink"] = section.fortilink
        options["inventory_platform"] = record.platform
    if platform == PLATFORM_FORTIADC and section.tls_fingerprint is not None:
        options["fortiadc_tls_fingerprint"] = section.tls_fingerprint
    return options


def validated(platform, metadata):
    """Whether the collection itself validated the end of the export or named its gap."""
    return (platform == PLATFORM_FORTIADC and metadata is not None
            and (metadata.tree is not None or metadata.integrity_reason))


def present_sections(platform, metadata):
    """The test whether the collection holds a required section; None where the shared test applies."""
    if platform == PLATFORM_FORTIADC and metadata is not None and metadata.tree is not None:
        present = fortiadc_audit.present_sections(metadata.tree)
        return lambda name: " ".join(name.split()) in present
    if platform == PLATFORM_FORTISWITCH and metadata is not None:
        # Required sections name FortiSwitch steps; an unanswered or failed step is missing.
        return lambda name: metadata.visibility(name).state == VISIBLE
    return None
