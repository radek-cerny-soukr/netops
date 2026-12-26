"""Extreme in the device access of the Admin: the pinned Fabric Engine sessions and the collected EXOS snapshot.

The methods of the Admin's access (netops_admin.access.DeviceAccess) call these functions with itself as `access`. A
refusal is an error of netops_core.api (the Admin converts it); an error of the access itself passes unchanged.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import re
from types import SimpleNamespace

from netops_core import hostkey, session, ssh, ssh_collection
from netops_core.api import SNAPSHOT_INCOMPLETE, AccessError, SnapshotRejected

from ..audit import exos_collect
from ..identity import fabric_engine_ssh

# The collected snapshot: the order of the commands comes from the plugin layer, the session from Core.
COLLECT_LAYERS = {ssh_collection.EXOS: exos_collect}
# A configured host_key builds the known-hosts line of these platforms without a scan (the reason is in
# DeviceAccess._host_key of the Admin).
PINNED_KEY_PLATFORMS = ("exos",)
# EXOS runs further channels in an open connection (measured on 33.6.1.14 and 33.7.1.6), so an operation of the Admin
# logs in once per account.
SHARED_SSH_PLATFORMS = MULTIPLEXED_SSH_PLATFORMS = ("exos",)
# The query that lists the sessions of the switch (exos.QUERY_SESSIONS).
SESSION_LISTINGS = ("show session",)
# The platforms whose managed accounts Admin verifies by a fresh login (exos_aaa).
MANAGED_LOGIN_PLATFORMS = ("exos",)
MANAGED_LOGIN_REFUSED = "a login of a managed account exists only on Extreme Switch Engine (EXOS)"
DUMP_UNREADABLE = "device_answer_unreadable"
_DUMP_REFUSALS = {
    "pager": "the answer of show configuration is paged",
    "truncated": "the answer of show configuration is cut off or incomplete",
    "unknown-end-format": "show version and show switch do not name one release and one model, so the end of show "
                          "configuration cannot be checked",
}
# The dump of a model whose last module is not known: it passed every check that needs no model and ends with the same
# module as the first dump of the operation.
_END_NOT_VERIFIED = "end-not-verified"
# A stack: the System Type of show switch ends with (Stack), show version names its slots.
_STACK = re.compile(r"^(?:System Type:.*\(Stack\)|Slot-[0-9]+[ \t]*:)", re.M | re.I)


def identity_answers(access) -> dict:
    """The answers of show version and show switch ("version", "model") that the first accepted snapshot of this
    operation read; empty outside an operation and on a stack. A change does not alter the release or the model."""
    connections, answers = getattr(access, "exos_identity", None) or (None, {})
    return answers if connections is not None and connections is access._ssh_connections else {}


def _same_end(access, model, last_module) -> bool:
    """The dump of a model without a known end closes with the same module as the first one of this operation."""
    connections, _model, first = getattr(access, "exos_unverified_end", None) or (None, None, None)
    if access._ssh_connections is None or connections is not access._ssh_connections:
        access.exos_unverified_end = access._ssh_connections, model, last_module
        return True
    return last_module == first


def preview_warnings(access) -> list:
    """The warning of a preview whose dump came from a model without a known end."""
    unverified = getattr(access, "exos_unverified_end", None)
    if unverified is None:
        return []
    return ["The end of show configuration is not verified for the switch model %s: Admin does not know its last module "
            "and compares it only with the first read of the same operation" % unverified[1]]


def snapshot_layers(access, layers) -> dict:
    """The collection layers of one snapshot. On Switch Engine every dump is checked by the model as in the Auditor, and
    a model without a known end by _same_end; after the first accepted one only show configuration is read."""
    if access.device.platform != ssh_collection.EXOS:
        return layers
    layer, known = layers[ssh_collection.EXOS], identity_answers(access)

    def metadata(text, answers, collect, platform):
        answers = known or answers
        found = layer.metadata(text, answers, collect, platform)
        model = layer.model_without_known_end(answers)
        if found.integrity_reason == "unknown-end-format" and model is not None:
            same = _same_end(access, model, layer.l1_exos.parse(text).last_module)
            found = replace(found, integrity_reason=_END_NOT_VERIFIED if same else "truncated")
        accepted = found.complete or found.integrity_reason == _END_NOT_VERIFIED
        if (not known and accepted and access._ssh_connections is not None
                and not any(map(_STACK.search, answers.values()))):
            access.exos_identity = access._ssh_connections, dict(answers)
        return found

    steps = layer.SSH_STEPS[:1] if known else layer.SSH_STEPS
    return {**layers, ssh_collection.EXOS: SimpleNamespace(**{**vars(layer), "SSH_STEPS": steps, "metadata": metadata})}


def require_complete(access, taken) -> None:
    """Refuse an incomplete Switch Engine dump: before a write it refuses the operation, after a write the change is
    not verified."""
    if (access.device.platform == ssh_collection.EXOS and not taken.metadata.complete
            and taken.metadata.integrity_reason != _END_NOT_VERIFIED):
        refused = SnapshotRejected([_DUMP_REFUSALS[taken.metadata.integrity_reason]], SNAPSHOT_INCOMPLETE)
        refused.reason_codes = [DUMP_UNREADABLE]
        raise refused


@contextmanager
def fabric_engine_shell(access, *, check=False, shell_class, query_seconds):
    from .backup_fabric_engine import read_startup

    credential = access.check_credential if check else access.credential
    address = (access.device.check_address or access.device.address) if check else access.device.address
    try:
        # Fabric Engine can pause while re-enabling IS-IS after vIST configuration.
        shell = fabric_engine_ssh.open_session(access.device, credential, address=address,
                                               timeout_seconds=query_seconds,
                                               idle_timeout_seconds=15.0 if check else 45.0)
    except (hostkey.HostKeyError, session.SessionError, ssh.SshError, OSError) as exc:
        raise AccessError("Fabric Engine pinned ACLI session failed (%s)" % getattr(exc, "code", "unavailable")) from None
    try:
        startup_reader = None if check else lambda path: read_startup(access.device, credential, path).data.decode("utf-8")
        yield shell_class(shell, startup_reader=startup_reader)
    finally:
        shell.close()


def fabric_engine_account_login(access, login, password):
    from netops_core.vault import Credential

    credential = Credential("Fabric Engine verification", "password", password, login)
    try:
        with fabric_engine_ssh.open_session(access.device, credential) as shell:
            return shell.enable().mode == "privileged_exec" and shell.inspect_capabilities().role == "ro"
    except (hostkey.HostKeyError, session.SessionError, ssh.SshError, OSError):
        return False


def fabric_engine_account_login_refused(access, login, password):
    from netops_core.vault import Credential

    credential = Credential("Fabric Engine removal verification", "password", password, login)
    try:
        with fabric_engine_ssh.open_session(access.device, credential, connect_timeout_seconds=8):
            return False
    except session.SessionError as exc:
        return exc.code == "credential_refused"
    except (hostkey.HostKeyError, ssh.SshError, OSError):
        return False
