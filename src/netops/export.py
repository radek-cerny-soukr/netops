"""Offline, role-separated export of operator configuration."""
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
import json
import os
import re
import sys

from . import __version__, access_tokens, auditor_delegation, operator, state_key, state_seal
from .bootstrap import demote, role_environment
from .export_format import MAX_BYTES, SCHEMA, check_payload, seal
from .files import PENDING_UPGRADE, STATE, UIDS, read_private
from .state import OperatorAccessError, StateCompatibilityError, auditor_settings, read_state_settings


class ExportRefused(OperatorAccessError):
    pass


BUSY = ("Export refused: NetOps is running or another operator command holds the state. "
        "Stop NetOps with docker compose stop, then run the export again. Nothing was written.")
TERMINAL = ("Export refused: the export is binary; redirect the output to a file, "
            "for example: docker compose run --rm -T netops export > netops.export")
VERSION = ("Export refused: this state is NetOps {state_version}; export needs the state of NetOps {version}. "
           "Start NetOps {version} once with docker compose up -d --wait, stop it with docker compose stop, then export.")
PROBLEMS = {
    "unfinished": ("Export refused: an Admin change is not finished on {device} (operation {operation}). "
                   "Finish it or resolve it with the Admin recover command, then export again. Nothing was written."),
    "armed": ("Export refused: a safeguard is armed on {device} (operation {operation}). "
              "Wait until the change is confirmed or reverted, or resolve it with the Admin recover command, "
              "then export again. Nothing was written."),
    "blocked": ("Export refused: Admin device {device} is blocked ({reason}). Resolve it with the Admin recover "
                "or unblock command, then export again. A block is not exported, so the new instance would not "
                "know about it. Nothing was written."),
}


@contextmanager
def _locked():
    if os.geteuid() != 0:
        raise ExportRefused("Use the image default container user for this operator command; remove any --user override")
    try:
        descriptor = operator.acquire_state(read_only=True)
    except OperatorAccessError as error:
        if isinstance(error, operator.InstanceRunningError) or str(error) == operator.STORE_BUSY_MESSAGE:
            raise ExportRefused(BUSY) from None
        raise
    except (StateCompatibilityError, FileNotFoundError):
        settings = read_state_settings(STATE, allow_previous=True)
        if settings["product_version"] != __version__:
            raise ExportRefused(VERSION.format(state_version=settings["product_version"], version=__version__)) from None
        raise ExportRefused("Export refused: the instance lock is missing. Start NetOps once, then stop it.") from None
    try:
        if os.path.lexists(STATE / "gateway" / PENDING_UPGRADE):
            raise ExportRefused("Export refused: the state upgrade is incomplete. Start NetOps once, then stop it.")
        yield state_key.require()
    finally:
        operator.release_state(descriptor)


def _read(path):
    return read_private(path, owner=os.geteuid())


def _json(path):
    return json.loads(_read(path), object_pairs_hook=operator.strict_pairs)


def _unseal(path, purpose):
    return state_seal.unseal(_read(path), state_key.key(), purpose)


def _vault(directory):
    return json.loads(_unseal(directory / "vault.json", state_key.VAULT_PURPOSE),
                      object_pairs_hook=operator.strict_pairs)


def _ca(directory):
    return {"certificate_pem": _read(directory / "ca.pem").decode("ascii"),
            "key_pem": _unseal(directory / "ca.key", state_key.CA_KEY_PURPOSE).decode("ascii")}


def _gateway(directory):
    settings = read_state_settings(STATE)
    retired = {}
    for path in sorted(directory.iterdir()):
        if re.fullmatch(r"retired-ca-[0-9]+", path.name):
            if path.is_symlink() or not path.is_dir():
                raise ValueError("Invalid retired CA")
            retired[path.name] = _ca(path)
    owner = access_tokens.reveal(STATE, access_tokens.OWNER_FILE)
    try:
        read = access_tokens.reveal(STATE, access_tokens.READ_FILE)
    except FileNotFoundError:
        read = None
    data = {
        "settings": {k: settings[k] for k in ("server_name", "external_port", "admin_enabled", "audit")},
        "ca": _ca(directory),
        "retired_cas": retired,
        "tokens": {"owner": owner, "read": read},
        "auditor_delegation": {key: asdict(grant) for key, grant in auditor_delegation.grants(STATE)},
    }

    if "ca_file" in settings["audit"]:
        data["syslog_ca_pem"] = _read(directory / "syslog-ca.pem").decode("ascii")
    return data


def _collect(role, enabled):
    directory = role_environment(role)
    if role == "gateway":
        return _gateway(directory)
    if role == "helper":
        from netops_helper.export_state import collect
        return collect(directory, _json, _vault)
    if role == "auditor":
        from netops_auditor.export_state import collect
        return collect(directory, auditor_settings(directory, read_private), _json, _vault,
                       auditor_delegation.NAME.fullmatch)
    from netops_admin.export_state import collect
    data, problems, count = collect(directory, _json, _vault, _read, enabled=enabled)
    return data, [asdict(problem) for problem in problems], count


def _role(role, *, enabled=True):
    uid = UIDS[role]
    state_key.provide(uid)
    reader, writer = os.pipe()
    try:
        child = os.fork()
    except BaseException:
        os.close(reader)
        os.close(writer)
        raise
    if child == 0:
        try:
            os.close(reader)
            demote(uid)
            with os.fdopen(writer, "wb") as stream:
                data = _collect(role, enabled)
                stream.write(json.dumps(data, allow_nan=False, separators=(",", ":")).encode())
        except BaseException:
            # Do not expose a parser exception, a path or any document content.
            os._exit(1)
        os._exit(0)
    os.close(writer)
    try:
        with os.fdopen(reader, "rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    finally:
        _, status = os.waitpid(child, 0)
    if status or len(raw) > MAX_BYTES:
        raise ExportRefused(f"Export refused: cannot read the private {role} state. Nothing was written.")
    return json.loads(raw)


def _payload():
    gateway = _role("gateway")
    enabled = gateway["settings"]["admin_enabled"]
    admin, problems, confirmed = _role("admin", enabled=enabled)
    if problems:
        raise ExportRefused("\n".join(PROBLEMS[item["kind"]].format(**item) for item in problems))
    data = {"gateway": gateway, "helper": _role("helper"), "auditor": _role("auditor")}
    if enabled:
        data["admin"] = admin
    if not all(grant["profile"] in data["auditor"]["delegated"] for grant in gateway["auditor_delegation"].values()):
        raise ExportRefused("Export refused: missing delegated Auditor profile. Nothing was written.")
    return {"schema": SCHEMA, "roles": sorted(data), **data}, confirmed


def build_payload() -> dict:
    with _locked():
        payload, _ = _payload()
        check_payload(payload)
        return payload


def check_ready() -> list[str]:
    try:
        build_payload()
    except (OperatorAccessError, StateCompatibilityError) as error:
        return str(error).splitlines()
    return []


def main(args) -> int:
    try:
        if not args.check and sys.stdout.isatty():
            raise ExportRefused(TERMINAL)
        with _locked() as key:
            payload, confirmed = _payload()
            summary = "NetOps " + __version__ + ", schema 1, roles: " + ", ".join(payload["roles"])
            if args.check:
                check_payload(payload)
                print(f"Ready to export {summary}. {confirmed} confirmed Admin changes cannot be undone "
                      "after import.", file=sys.stderr)
            else:
                data = seal(payload, key)
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
                print(f"Exported {summary}. SHA-256 {hashlib.sha256(data).hexdigest()}", file=sys.stderr)
    except (OperatorAccessError, StateCompatibilityError) as error:
        print(error, file=sys.stderr)
        return 2
    return 0
