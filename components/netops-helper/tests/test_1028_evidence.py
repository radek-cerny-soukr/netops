"""Enrolment conditions and device log masking by vendor: the plugin decides, the role keeps the order of the checks."""

import ast
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_helper import auth, device_logs, inventory, read_visibility, sanitize

SOURCE = Path(inventory.__file__).resolve().parent
VENDOR_PLATFORMS = {"fortinet", "fortios", "fortiadc", "exos", "fabric_engine", "linux", "ruckus_unleashed",
                    "ruckus_zoneflex"}
FT, XT, RU = "read.enrolment_fortinet", "read.enrolment_fabric_engine", "read.enrolment_zoneflex"


def layer(family, name):
    return registry.layer(Family[family], name)


@pytest.mark.parametrize(("family", "module", "names"), [
    ("FORTINET", FT, ("_checked_rest", "_REST_ALTERNATIVE", "section_warnings", "check_rest_context", "INVENTORY_NAMES")),
    ("EXTREME", XT, ("fabric_engine_privileged_access", "check_section", "check_context")),
    ("RUCKUS", RU, ("zoneflex_catalogue_only", "check_section", "check_context", "PROFILE")),
    ("RUCKUS", "read.logs_ruckus", ("ruckus_profile", "versioned_configuration", "versioned_read")),
    ("EXTREME", "disclosure.sanitize_exos", ("mask_logged_command", "redact_log")),
    ("LINUX", "disclosure.sanitize_linux", ("redact_log",)),
    ("RUCKUS", "disclosure.ruckus_redaction", ("redact_log",)),
])
def test_the_plugin_has_the_vendor_part(family, module, names):
    assert [name for name in names if not hasattr(layer(family, module), name)] == []


def test_the_plugin_keeps_the_log_platforms_with_the_log_rules():
    from netops_core.plugins.ft.disclosure.sanitize import LOG_PLATFORMS

    assert LOG_PLATFORMS == {"fortinet", "fortiadc"} and not hasattr(layer("FORTINET", FT), "LOG_PLATFORMS")


def test_the_role_keeps_no_copy():
    assert not hasattr(inventory, "_checked_rest")
    assert not hasattr(inventory, "_REST_ALTERNATIVE")
    for module in (auth, inventory):
        assert not hasattr(module, "fabric_engine_privileged_access")
        assert not hasattr(module, "zoneflex_catalogue_only")


@pytest.mark.parametrize(("module", "function"), [
    ("auth.py", "decode"), ("inventory.py", "section"), ("inventory.py", "_checked_platform"),
    ("device_logs.py", "strip_log_output"), ("read_visibility.py", "stated_flags"),
    ("sanitize.py", "_mask_logged_command"), ("sanitize.py", "redact_device_log"),
])
def test_the_shared_step_compares_no_vendor_platform(module, function):
    tree = ast.parse((SOURCE / module).read_text(encoding="utf-8"))
    found = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == function]
    assert len(found) == 1
    named = {item.value for node in ast.walk(found[0]) if isinstance(node, ast.Compare)
             for item in ast.walk(node) if isinstance(item, ast.Constant) and isinstance(item.value, str)}
    assert not named & VENDOR_PLATFORMS


def test_importing_the_role_modules_activates_no_plugin():
    subprocess.run([sys.executable, "-B", "-c", """
import sys
import netops_helper.inventory
loaded = [name for name in sys.modules if name.startswith('netops_core.plugins.')]
assert not [name for name in loaded if 'enrolment' in name], loaded
"""], check=True)


def test_the_inventory_name_of_a_platform():
    assert [inventory._checked_platform("x", value) for value in (None, "fortios", "exos", "linux")] == [
        None, "fortios", "exos", "linux"]


# --- enrolment --------------------------------------------------------------------------------------------------

def refusal(call):
    try:
        call()
    except (inventory.InventoryError, auth.AuthenticationContextError, ValueError) as error:
        return type(error).__name__, str(error)
    return None


@pytest.mark.parametrize(("credential", "pin", "platform", "item", "kinds", "text"), [
    (None, None, "exos", {}, {}, None),
    (" ", "a", "fortios", {}, None, "fortios_rest_credential must name an api-token credential"),
    ("token", "a", "fortios", {}, {"token": "password"},
     "fortios_rest_credential must name an existing api-token credential; value withheld"),
    ("token", "a", "exos", {}, None, "FortiOS REST requires the fortios platform"),
    ("token", None, "fortios", {}, None, "FortiOS REST requires a certificate SHA-256 pin or tls_ca_certificate"),
    ("token", None, "fortios", {"tls_ca_certificate": "/x"}, {"token": "api-token"}, None),
])
def test_rest_fields_of_the_section(credential, pin, platform, item, kinds, text):
    found = refusal(lambda: layer("FORTINET", FT)._checked_rest(
        credential, pin, platform, item, kinds, error=inventory.InventoryError))
    assert found == (None if text is None else ("InventoryError", text))


@pytest.mark.parametrize(("arguments", "refused"), [
    ((None, None, None, "exos"), False), (("t", "pin", None, "fortinet"), False), (("t", None, "/ca", "fortinet"), False),
    (("t", None, None, "fortinet"), True), (("t", "pin", None, "fortiadc"), True), (("t", "pin", None, None), True),
])
def test_rest_fields_of_the_context(arguments, refused):
    found = refusal(lambda: layer("FORTINET", FT).check_rest_context(*arguments))
    assert found == (("ValueError", "FortiOS REST requires a FortiOS target and certificate pin or CA") if refused else None)


READ, ADMIN = "read-only", "admin-bounded"


@pytest.mark.parametrize(("key", "role", "queries", "text"), [
    (None, READ, ("version",), "Fabric Engine requires the enrolled SSH host public key"),
    ("k", READ, ("version",), None),
    ("k", READ, ("snapshot",), "Fabric Engine privileged queries require an admin-bounded enrollment"),
    ("k", ADMIN, (), "Fabric Engine admin-bounded enrollment is limited to fixed privileged reads"),
    ("k", ADMIN, ("version",), None),
])
def test_fabric_engine_enrolment(key, role, queries, text):
    rules = layer("EXTREME", XT)
    context = SimpleNamespace(ssh_platform="fabric_engine", host_key=key, account_role=role, enabled_queries=queries,
                              sftp_roots=(), read_inventory={}, snmp_usm=None)
    found = refusal(lambda: rules.check_context(context, error=auth.AuthenticationContextError))
    assert found == (None if text is None else ("AuthenticationContextError", text))
    entry = SimpleNamespace(host_key=key)
    found = refusal(lambda: rules.check_section("here", entry, "fabric_engine", role, queries, (), {}, None,
                                                inventory_error=inventory.InventoryError, role_error=inventory.RoleError))
    assert found == (None if text is None else ("InventoryError" if key is None else "RoleError", "here: " + text))


@pytest.mark.parametrize(("key", "kind", "role", "queries", "expected"), [
    (None, "password", READ, ("wlans",), "InventoryError"), ("k", "ssh-key", READ, ("wlans",), "InventoryError"),
    ("k", "password", ADMIN, (), "RoleError"), ("k", "password", ADMIN, ("wlans",), None),
])
def test_zoneflex_enrolment(key, kind, role, queries, expected):
    rules = layer("RUCKUS", RU)
    entry = SimpleNamespace(host_key=key, platform="ruckus_zoneflex", credential="c")
    found = refusal(lambda: rules.check_section(
        "here", entry, {"c": kind}, "ruckus_zoneflex", role, queries, (), {}, None,
        inventory_error=inventory.InventoryError, role_error=inventory.RoleError))
    assert (found and found[0]) == expected
    context = SimpleNamespace(ssh_platform="ruckus_zoneflex", host_key=key, credential_kind=kind, account_role=role,
                              enabled_queries=queries, sftp_roots=(), read_inventory={}, snmp_usm=None)
    found = refusal(lambda: rules.check_context(context, error=auth.AuthenticationContextError))
    assert (found and found[0]) == (expected and "AuthenticationContextError")


def test_the_conditions_leave_other_platforms_alone():
    other = SimpleNamespace(ssh_platform="cisco_ios", host_key=None, account_role=ADMIN)
    for family, name in (("EXTREME", XT), ("RUCKUS", RU)):
        assert layer(family, name).check_context(other, error=AssertionError) is None


# --- device logs ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("platform", "line", "expected"), [
    ("exos", "CLI command: configure account admin encrypted S3cretHash",
     "CLI command: configure account admin encrypted <REDACTED>"),
    ("exos", "x configure snmp add community readonly S3cretWord",
     "x configure snmp add community readonly <REDACTED>"),
    ("fortinet", "set psksecret S3cretWord", "set psksecret <REDACTED>"),
    ("linux", "COMMAND=/usr/bin/mysqldump -pS3cretWord db", "COMMAND=/usr/bin/mysqldump -p<REDACTED> db"),
    ("ruckus_unleashed", "event passphrase = S3cretWord tail", "event passphrase = <REDACTED>"),
    ("", "plain line", "plain line"),
])
def test_device_log_masking(platform, line, expected):
    assert sanitize.redact_device_log(line, platform=platform) == expected


@pytest.mark.parametrize(("tool", "platform", "query", "ok", "version", "stripped"), [
    ("config_read", "ruckus_unleashed", None, True, 2, True),
    ("config_read", "ruckus_unleashed", None, False, 2, False),
    ("config_read", "exos", None, True, 2, False),
    ("ssh_read", "ruckus_unleashed", "config_settings", True, 2, True),
    ("ssh_read", "ruckus_unleashed", "config_settings", False, 2, False),
    ("ssh_read", "ruckus_zoneflex", "wlans", False, 2, True),
    ("ssh_read", "ruckus_zoneflex", "wlans", True, 1, False),
    ("ssh_read", "ruckus_zoneflex", "version", True, 2, False),
])
def test_version_2_ruckus_text_is_kept_out_of_the_generic_redaction(tool, platform, query, ok, version, stripped):
    result = {"structuredContent": {"platform": platform, "query": query, "ok": ok, "redaction_version": version,
                                    "untrusted_device_output": "name known-secret"}}
    _, restore = device_logs.strip_log_output(result, tool, ("known-secret",))
    assert (restore is not None) is stripped


def test_stated_flags_are_of_zoneflex():
    assert read_visibility.stated_flags("ruckus_zoneflex", "management_access") is not None
    assert read_visibility.stated_flags("exos", "management_access") is None
