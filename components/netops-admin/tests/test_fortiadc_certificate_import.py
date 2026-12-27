"""Certificate import and recovery through the released CLI and journal entry points."""

import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from fake_fortios import FakeFortiOS
from test_execute import make_runtime, steps
from test_family_recover import interrupted

from netops_admin import cli, config, execute
from netops_admin.errors import Rejected
from netops_admin.fortinet_execution import certificates


@pytest.mark.parametrize("removed", [False, True])
def test_certificate_import_rejects_non_adc(tmp_path, monkeypatch, capsys, removed):
    runtime = make_runtime(tmp_path, FakeFortiOS())
    if removed:
        del runtime.config.devices["lab"]
    monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
    before = runtime.store.records()
    rc = cli.main(["certificate-import", "--config", "admin.json", "--device", "lab", "--name", "example",
                   "--certificate", "certificate.pem", "--key", "key.pem"], require_export=False)
    assert rc == cli.EXIT_REJECTED
    reply = json.loads(capsys.readouterr().out)
    assert reply["result"] == "rejected"
    assert reply["reason_codes"] == ["object_missing" if removed else "fortiadc_certificate_input_invalid"]
    assert runtime.store.records() == before


@pytest.mark.parametrize("started", [False, True])
@pytest.mark.parametrize("inventory", ["changed", "removed", "unchanged"])
@pytest.mark.parametrize("platform", ["fortiadc", None, "fortios"])
def test_recover_certificate_import(tmp_path, started, inventory, platform):
    plan = dict(device="lab", table=certificates.CERT_TABLE, op="create")
    if platform is not None:
        plan["platform"] = platform
    runtime = interrupted(tmp_path, certificates.KIND, plan=plan, steps=[{"step": "change_start"}] if started else [])
    runtime.access_factory = Mock(side_effect=AssertionError("unexpected device access"))
    if inventory == "removed":
        del runtime.config.devices["lab"]
        before = runtime.store.records()
        with pytest.raises(Rejected) as error:
            execute.recover(runtime, "lab")
        assert error.value.reason_codes == ["object_missing"]
        assert runtime.store.records() == before
    else:
        if inventory == "unchanged":
            # The incomplete endpoint must fail the plugin's identity check before any access.
            runtime.config.devices["lab"] = replace(runtime.config.devices["lab"], platform="fortiadc")
        record, = execute.recover(runtime, "lab")
        assert record["status"] == "finished"
        assert runtime.store.operation(record["change_id"]) == record
        if started:
            assert (record["result"], record["reason"]) == ("unknown", "product_identity")
            assert steps(record) == ["change_start", "recovery_start", "recovery_read_failed"]
            assert record["steps"][-1]["detail"] == "product_identity"
            assert runtime.store.blocked("lab")["change_id"] == record["change_id"]
        else:
            assert record["result"] == "rejected"
            assert record["reason_codes"] == ["interrupted_before_mutation"]
            assert steps(record) == []
            assert not runtime.store.blocked("lab")
    runtime.access_factory.assert_not_called()


def test_cli_recover_continues_after_device_replacement(tmp_path, monkeypatch, capsys):
    plan = dict(device="lab", table=certificates.CERT_TABLE, op="create", platform="fortiadc")
    runtime = interrupted(tmp_path, certificates.KIND, plan=plan, steps=[{"step": "change_start"}])
    first, = runtime.store.records()
    second = dict(first, change_id="d" * 32, request_id="req-next-import", steps=[])
    runtime.store.save(second)
    monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
    rc = cli.main(["recover", "--config", "admin.json", "--device", "lab"], require_export=False)
    assert rc == cli.EXIT_CONFIRMED_BLOCKED
    settled = json.loads(capsys.readouterr().out)["settled"]
    assert [item["result"] for item in settled] == ["unknown", "rejected"]
    assert runtime.store.operation(first["change_id"])["reason"] == "product_identity"
    assert runtime.store.operation(second["change_id"])["reason_codes"] == ["interrupted_before_mutation"]
    assert not runtime.store.running("lab")
