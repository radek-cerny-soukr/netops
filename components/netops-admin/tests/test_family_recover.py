"""Recover asks the module of the family; the role keeps the journal, the locks and the order of the steps."""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from fake_fortios import FakeFortiOS
from test_execute import make_runtime, steps

from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected

SOURCE = Path(execute.__file__).with_name("execute_recover.py")
# The decisions and steps that each family holds.
OWNED = {
    "ft": ("maintenance", "restore", "certificate_import", "quarantine", "schema_access", "settle_ntp",
           "stop_api_before_write", "unproven_identity", "another_identity", "adc_return_failure", "blocked_import",
           "compensation_pending", "_recover_adc_compensation", "unverified_safeguard"),
    "xt": ("recover_pair", "settled_as_pair", "recover_transaction", "file_access", "cycle_needs_proof",
           "recover_cycle"),
    "lx": ("owns", "refusal", "recover"),
    "ru": ("owns", "recover_zoneflex", "unverified_passphrase", "relay_unconfirmed", "confirmed_warning",
           "returned_partially", "relay_recovery_pending"),
    "cisco": ("_recover_capture", "snmp_user", "capture_unfinished", "refresh_sent", "account_after",
              "bounce_confirmed", "recover_cycle"),
    "eos": ("boot", "finish_boot", "individual", "recover_individual", "cycle_failures", "recover_cycle"),
    "junos": ("reboot", "recover_reboot"),
}


def family(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_recover")
    layers = {"ft": lambda: plugin_host.family_layer("fortios", "adapter.recover_fortinet"),
              "xt": lambda: plugin_host.xt_layer("adapter.recover_extreme"),
              "lx": lambda: plugin_host.lx_layer("adapter.recover_linux"),
              "ru": lambda: plugin_host.ru_layer("adapter.recover_ruckus")}
    return layers[name]() if name in layers else importlib.import_module("netops_admin.family_%s_recover" % name)


@pytest.mark.parametrize("name", OWNED)
def test_the_family_holds_its_part_of_recover(name):
    module = family(name)
    assert [each for each in OWNED[name] if not callable(getattr(module, each, None))] == []


def test_the_shared_recover_compares_no_platform_and_no_adapter():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    platforms = plugin_host.registry().aliases.keys() | plugin_host.registry().systems | {"iosxe", "nxos", "junos"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            values = {each.value for each in ast.walk(node) if isinstance(each, ast.Constant)}
            assert not values & platforms, node.lineno
            assert not (isinstance(node.ops[0], ast.Is) and ast.unparse(node.left) == "adapter"), node.lineno


def interrupted(tmp_path, kind, **fields):
    runtime = make_runtime(tmp_path, FakeFortiOS())
    Path(runtime.config.audit_file).parent.mkdir(mode=0o700, exist_ok=True)
    record = {"change_id": "c" * 32, "request_id": "req-family-recover", "device": "lab", "kind": kind,
              "status": "running", "at": "2026-01-01T00:00:00+00:00", "steps": [], **fields}
    runtime.store.save(record)
    return runtime


@pytest.mark.parametrize("kind", ["linux-guarded", "fabric-engine-guarded", "fabric-engine-restart-restore"])
def test_a_transaction_of_another_system_stays_open_as_plan_changed(tmp_path, kind):
    runtime = interrupted(tmp_path, kind)
    settled, = execute.recover(runtime, "lab")
    assert (settled["status"], settled["result"], settled["reason_codes"]) == ("running", "unknown", ["plan_changed"])
    assert runtime.store.operation("c" * 32) == settled


def test_a_refused_restart_check_keeps_its_reason_code(tmp_path, monkeypatch):
    """The role refusal crosses into the plugin and the role journals its first code."""
    runtime = interrupted(tmp_path, "fabric-engine-restart-restore")
    device = SimpleNamespace(name="lab", platform="fabric_engine", host_key_fingerprint="SHA256:" + "A" * 43)
    runtime.config.devices["lab"] = device

    def refuse(*_arguments):
        raise Rejected(["session"], reason_codes=["fabric_engine_read_timeout", "second"])

    monkeypatch.setattr(execute, "_recover_fabric_engine_restart", refuse)
    settled, = execute.recover(runtime, "lab")
    assert (settled["result"], settled["reason_codes"]) == ("unknown", ["fabric_engine_read_timeout"])


def test_an_unreachable_fortiadc_leaves_the_compensation_pending(tmp_path):
    runtime = interrupted(tmp_path, "change")
    record = runtime.store.operation("c" * 32)
    record["plan"] = {}

    def unreachable(_device):
        raise TimeoutError("synthetic")

    runtime.access_factory = unreachable
    seen = []
    host = SimpleNamespace(execute=SimpleNamespace(
        stored_plan=lambda _runtime, item: item["plan"],
        step=lambda _runtime, item, name, detail=None: seen.append((name, detail))))
    assert family("ft")._recover_adc_compensation(runtime, None, record, host=host, exec_fortiadc=None) is record
    assert seen == [("recovery_start", None), ("recovery_access_failed", "TimeoutError")]


def test_a_record_before_any_write_is_rejected(tmp_path):
    settled, = execute.recover(interrupted(tmp_path, "change"), "lab")
    assert (settled["result"], settled["reason"]) == ("rejected", "interrupted before any mutation")
    assert steps(settled)[0] == "recovery_start"


@pytest.mark.parametrize("op, confirmed, returned", [
    ("create", "CREATED_PASSPHRASE", ("reverted", "CHANGED_PASSPHRASE")),
    ("update", "CHANGED_PASSPHRASE", ("reverted", "CHANGED_PASSPHRASE")),
    ("delete", "CHANGED_PASSPHRASE", ("revert-failed", "NEW_PASSPHRASE")),
])
def test_a_generated_wlan_passphrase_is_reported(op, confirmed, returned):
    ruckus, module = plugin_host.ru_layer("plan.ruckus"), family("ru")
    line = ["open wpa2 passphrase %s algorithm aes" % ruckus.PASSPHRASE_TOKEN]
    plan = {"platform": "ruckus", "table": ruckus.TABLE, "op": op, "commands": line, "inverse": line}
    assert module.confirmed_warning(plan) == getattr(ruckus, confirmed)
    assert module.returned_partially(plan, {"compensation_applied"}) == (returned[0], getattr(ruckus, returned[1]))
    assert module.returned_partially(plan, set()) is None
    assert module.confirmed_warning({**plan, "commands": []}) is None
    assert module.confirmed_warning({**plan, "platform": "fortios"}) is None


@pytest.mark.parametrize("recorded, warnings, unproven, another", [
    (None, [], False, False), (None, ["new"], True, True), (["new"], ["new"], False, False),
    (["old"], ["new"], False, True),
])
def test_only_the_checked_identity_is_this_change(recorded, warnings, unproven, another):
    module = family("ft")
    record = {} if recorded is None else {"confirm_identity": recorded}
    assert module.unproven_identity(True, warnings, record) is unproven
    assert module.another_identity(record, warnings, unproven) is another
