"""Only the Fabric Engine (VOSS) backup adapter opens a session or reads files over SFTP."""

import ast
from pathlib import Path

import pytest

ADAPTER = Path(__file__).resolve().parents[2] / "src/netops_core/plugins/xt/adapter"
COMMON = {"__future__", "dataclasses", "hashlib", "json", "re"}
HOST = {"netops_core.domain.Role", "netops_core.api.Rejected", "netops_core.host.current_host"}
SESSION = {"netops_core.session.SessionError"}
REDACTION = {"netops_core.secret_classes.ADMIN_SNAPSHOT_INPUTS",
             "netops_core.secret_classes.SECRET_CLASS_REDACTION_VERSION", "..disclosure.voss"}
ALLOWED = {
    "backup_fabric_engine": HOST | REDACTION | {
        "datetime.datetime", "datetime.timezone", "netops_core.hostkey", "netops_core.session", "netops_core.ssh",
        ".sftp_fabric_engine.FABRIC_ENGINE_CONFIG_PATH", "netops_core.sftp.SftpError",
        ".sftp_fabric_engine.read_fabric_engine_configuration", "..identity.fabric_engine",
        "..identity.fabric_engine_config", "..identity.fabric_engine_ssh", ".exec_fabric_engine",
    },
    "exec_fabric_engine": HOST | SESSION | {
        "time", "typing.Protocol", "..plan.fabric_engine_enrollment",
        "..identity.fabric_engine", "..identity.fabric_engine_ssh.Prompt", "..identity.fabric_engine_ssh.Result",
        ".fabric_engine_execution", ".fabric_engine_save",
    },
    "fabric_engine_execution": SESSION | {
        "typing.Protocol", "..plan.fabric_engine_accounts",
        "..identity.fabric_engine_ssh.Result", "..plan.fabric_engine_l2.Confirmation",
        "..plan.fabric_engine_l2.Plan", "..plan.fabric_engine_l2.Refused", "..plan.fabric_engine_l2.read_output",
    },
    "fabric_engine_restore": HOST | {
        "difflib", "collections.abc.Callable", "hmac.compare_digest", "netops_core.api.Refused",
        "netops_core.files.write_private", ".sftp_fabric_engine.FABRIC_ENGINE_CONFIG_PATH", ".backup_fabric_engine",
    },
    "fabric_engine_save": HOST | SESSION | REDACTION | {"difflib.SequenceMatcher", "..identity.fabric_engine_config"},
}


@pytest.mark.parametrize("name", ALLOWED)
def test_adapter_imports(name):
    path = ADAPTER / (name + ".py")
    errors = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            prefix = ""
            if isinstance(node, ast.ImportFrom):
                if not node.level and node.module in COMMON:
                    continue
                prefix = "." * node.level + (node.module + "." if node.module else "")
            for item in node.names:
                if prefix + item.name not in ALLOWED[name] | COMMON:
                    errors.append((node.lineno, prefix + item.name))
        if name != "backup_fabric_engine" and isinstance(node, (ast.Name, ast.Attribute)):
            member = node.id if isinstance(node, ast.Name) else node.attr
            if member in {"open_session", "read_fabric_engine_configuration"}:
                errors.append((node.lineno, member))
    assert not errors, (path.name, errors)
