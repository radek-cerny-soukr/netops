"""Certificate import and recovery through the released CLI and journal entry points."""

import json
from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from fake_fortios import FakeFortiOS
from test_execute import make_runtime, steps
from test_family_recover import interrupted
from test_fortiadc_adc_routing import FIXTURES, account_blocks, setup_runtime

from netops_admin import cli, config, execute, fortinet_execution, plugin_host
from netops_admin.errors import Rejected
from netops_admin.fortinet_execution import certificates

ADMINISTRATORS = "show system admin"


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


@pytest.fixture
def importing(tmp_path, monkeypatch):
    """An enrolled FortiADC with an approved import. Only the device and its HTTPS session are simulated."""
    wire, runtime = setup_runtime(tmp_path, certified=True)
    private = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "adc.example")])
    leaf = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(private, hashes.SHA256()))
    certificate, key = tmp_path / "certificate.pem", tmp_path / "key.pem"
    certificate.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    key.chmod(0o600)
    data = json.loads((FIXTURES / "rest.json").read_text())
    installed, uploads = data["system_certificate_local"]["payload"], []

    def upload(_media_type, _body):
        uploads.append(1)
        installed.append({"mkey": "import-test", "status": "OK", "fingerprint": leaf.fingerprint(hashes.SHA1()).hex()})
        return 0

    session = SimpleNamespace(read=lambda endpoint, **_: data[endpoint]["payload"], upload_certificate=upload)
    monkeypatch.setattr(plugin_host.native("admin.fortiadc_certificate_import", "fortiadc"), "certificate_https",
                        lambda _device, _credential: nullcontext(session))

    def run(confirm=None, name="import-test"):
        return fortinet_execution.import_certificate(runtime, runtime.config.devices["adc"], name, certificate, key,
                                                     confirm)

    return SimpleNamespace(wire=wire, runtime=runtime, key=key, uploads=uploads, run=run,
                           approved=run()["plan_sha256"])


def test_import_blocks_on_an_administrator_mismatch_until_unblocked(importing, monkeypatch, capsys):
    runtime = importing.runtime
    monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config, **_: runtime)
    listing = importing.wire.answers[ADMINISTRATORS]
    with monkeypatch.context() as patch:
        patch.setitem(importing.wire.answers, ADMINISTRATORS,
                      listing.replace("config system admin\n", 'config system admin\n  edit "intruder"\n  next\n', 1))
        assert importing.wire.answers[ADMINISTRATORS] != listing
        # a preview does not read the administrators
        assert importing.run()["plan_sha256"] == importing.approved
        assert runtime.store.blocked("adc") is None
        rc = cli.main(["certificate-import", "--config", "admin.json", "--device", "adc", "--name", "import-test",
                       "--certificate", str(importing.key.with_name("certificate.pem")), "--key", str(importing.key),
                       "--confirm", importing.approved], require_export=False)
    assert rc == cli.EXIT_REJECTED
    reply = json.loads(capsys.readouterr().out)
    assert reply["result"] == "rejected"
    assert reply["reason_codes"] == ["accounts_inventory_mismatch"]
    assert reply["reasons"] == ["the write account sees other administrators than the configured ones: "
                                "not configured: intruder"]
    assert runtime.store.blocked("adc") == {"device": "adc", "change_id": None, "reason": "administrator table"}
    assert account_blocks(runtime) == [None]
    # the block stays after the table is right again, until a person lifts it
    with pytest.raises(Rejected) as blocked:
        importing.run(importing.approved)
    assert blocked.value.reason_codes == ["device_blocked"]
    assert not importing.uploads and not importing.wire.writes and not runtime.store.records()
    assert execute.unblock(runtime, "adc", "administrators inspected") is True
    assert importing.run(importing.approved)["result"] == "confirmed"
    assert importing.uploads == [1] and account_blocks(runtime) == [None]


@pytest.mark.parametrize("failure,code", [
    ("connection", "device_answer_unreadable"), ("truncated", "device_answer_unreadable"),
    ("key file", "fortiadc_certificate_input_invalid"), ("name", "fortiadc_certificate_input_invalid"),
    ("approval", "plan_changed"),
])
def test_import_does_not_block_without_a_proven_administrator_mismatch(importing, failure, code):
    runtime, read = importing.runtime, importing.wire.query
    reached = []

    def query(command):
        if command != ADMINISTRATORS:
            return read(command)
        reached.append(command)
        if failure == "connection":
            raise TimeoutError()
        return read(command).rpartition("end")[0]

    if failure in ("connection", "truncated"):
        importing.wire.query = query
    elif failure == "key file":
        importing.key.chmod(0o640)
    with pytest.raises(Rejected) as caught:
        importing.run("0" * 64 if failure == "approval" else importing.approved,
                      name="bad name!" if failure == "name" else "import-test")
    assert caught.value.reason_codes == [code]
    assert bool(reached) is (failure in ("connection", "truncated"))
    assert runtime.store.blocked("adc") is None
    assert not importing.uploads and not importing.wire.writes and not runtime.store.records()
    importing.wire.query = read
    importing.key.chmod(0o600)
    assert importing.run(importing.approved)["result"] == "confirmed"
    assert account_blocks(runtime) == []
