"""FortiADC plugin actions compared with the Admin implementation."""
from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace as NS

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from ft_admin_pins import pin


from ft_admin_host import admin_host
from netops_core.plugins.ft.adapter import exec_fortiadc
from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.plugins.ft.plan import fortiadc_certificate_import as cert
from netops_core.plugins.ft.plan import fortiadc_counter_actions as pc, fortiadc_ha_action as ph
from test_fortiadc_adc_routing import FIXTURES, setup_runtime


def refusal(error, function, *args, **kwargs):
    with pytest.raises(error) as caught:
        function(*args, **kwargs)
    exc = caught.value
    return exc.reasons, exc.reason_codes, exc.reason_details


@pytest.mark.parametrize("table", [ph.FAILOVER, ph.RETURN])
def test_ha(table):
    device = NS(name="adc", protected_device=False)
    req = NS(table=table, key="adc", endpoint_impact="adc",
             changes={"peer": "peer", "maintenance-window": "approved"})
    failover = table == ph.FAILOVER
    before = {"local": {"role": "primary" if failover else "secondary", "forced_standby": not failover},
              "peer": {"forced_standby": False}}
    new = ph.target(req, device)
    pin(new.commands)
    pin(ph.prediction(new, before))
    device.protected_device = True
    pin(refusal(api.Rejected, ph.target, req, device))


@pytest.mark.parametrize("table", [pc.ARP, *pc.TLS])
def test_counter(table):
    req = NS(table=table, key="app", endpoint_impact="app", changes={})
    before = ({"entries": [["192.0.2.1", "00:00:5e:00:53:01"]], "protected_entries": [["192.0.2.2", "app"]]}
              if table == pc.ARP else {"counters": {"total": [3, 5]}})
    new = pc.target(req)
    pin(new.listing)
    pin(new.commands(before, "7.6.7 build0676"))
    pin(pc.prediction(new, before))
    req.endpoint_impact = None
    pin(refusal(api.Rejected, pc.target, req))


@pytest.mark.parametrize("observe,args", [(ph.observe, (None,)), (pc.observe, (pc.CounterAction(pc.ARP, "app"), set()))])
def test_read_errors(observe, args):
    def read(command):
        raise failure

    failure = api.AccessError("timed out")
    assert refusal(api.Rejected, observe, read, *args)[1] == ["fortiadc_action_read_timeout"]
    failure = api.AuditSessionLost()
    with pytest.raises(api.AuditSessionLost):
        observe(read, *args)


@pytest.mark.parametrize("case", ["confirmed", "reverted", "unknown", "permissions", "accounts", "lost", "lost-recovery"])
def test_certificate(tmp_path, monkeypatch, case):
    wire, runtime = setup_runtime(tmp_path, certified=True)
    device = runtime.config.devices["adc"]
    host = admin_host(Operation(Role.ADMIN, "fortiadc", cert.KIND))
    options = dict(host=host, adapter=exec_fortiadc,
                   crypto=cert.CertificateCrypto(x509, hashes, serialization, UnsupportedAlgorithm))
    private = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "adc.example")])
    leaf = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(private, hashes.SHA256()))
    pem, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    pem.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    key.chmod(0o600)
    data = json.loads((FIXTURES / "rest.json").read_text())
    rows = data["system_certificate_local"]["payload"]

    def upload(media, body):
        assert media.startswith("multipart/form-data")
        rows.append({"mkey": "import-test", "status": "OK", "fingerprint": leaf.fingerprint(hashes.SHA1()).hex()})
        return 0

    def login(target, credential):
        assert credential in (wire.credential, wire.check_credential)
        return nullcontext(NS(read=lambda endpoint, **kw: data[endpoint]["payload"], upload_certificate=upload))

    monkeypatch.setattr(cert, "certificate_https", login)
    args = runtime, device, "import-test", pem, key
    if case == "permissions":
        key.chmod(0o640)
        failure = refusal(api.Rejected, cert.import_certificate, *args, **options)
        pin(failure)
        assert failure[1] == ["fortiadc_certificate_input_invalid"]
        return
    plan = cert.import_certificate(*args, **options)
    pin(plan)
    pin(refusal(api.Rejected, cert.import_certificate, *args, "0" * 64, **options))

    def lost(*args, **kwargs):
        raise api.AuditSessionLost("timeout")

    if case == "lost":
        monkeypatch.setattr(wire, "snapshot", lost)
        with pytest.raises(api.AuditSessionLost, match=".*") as failure:
            cert.import_certificate(*args, plan["plan_sha256"], **options)
        assert failure.value.failure == "timeout" and not wire.writes
        return
    if case == "accounts":
        invalid = replace(device, accounts=("unexpected",))
        tail = invalid, "import-test", pem, key, plan["plan_sha256"]
        expected = refusal(api.Rejected, cert.import_certificate, runtime, *tail, **options)
        pin(expected)
        assert expected[1] and not wire.writes
        # the import hands Admin the plugin's own adapter; its refusal must block like the refusal of a change
        assert runtime.store.blocked("adc") == {"device": "adc", "change_id": None, "reason": "administrator table"}
        return
    result = cert.import_certificate(*args, plan["plan_sha256"], **options)
    assert result["result"] == "confirmed"
    record = runtime.store.operation(result["change_id"])
    if case != "confirmed":
        record.update(status="running", result=None)
        if case == "lost-recovery":
            monkeypatch.setattr(cert, "certificate_https", lost)
            with pytest.raises(api.AuditSessionLost) as failure:
                cert.recover(runtime, device, record, host=host)
            assert failure.value.failure == "timeout"
            return
        if case == "reverted":
            rows.pop()
        else:
            rows[-1]["status"] = "invalid"
    assert cert.recover(runtime, device, record, host=host)["result"] == case


@pytest.mark.parametrize("table", [pc.ARP, *pc.TLS])
def test_observe_cli(table):
    from test_fortiadc_e18_actions import MaintenanceADC

    wire = MaintenanceADC()
    key = "port3" if table == pc.ARP else "vs-a"
    pin(pc.observe(wire.query, pc.CounterAction(table, key), set()))


@pytest.mark.parametrize("synced", [False, True])
def test_ha_observe(tmp_path, synced):
    from test_fortiadc_e18_actions import MaintenanceADC, make_runtime, pair

    local, peer = MaintenanceADC(), MaintenanceADC()
    pair(make_runtime(tmp_path, local), local, peer)
    local.synchronized = peer.synchronized = synced
    reads = local.fortiadc_ha_query, peer.fortiadc_ha_query
    if synced:
        pin(ph.observe(*reads))
    else:
        pin(refusal(api.Rejected, ph.observe, *reads))


@pytest.mark.parametrize("key,protected", [("port1", set()), ("port3", {"192.0.2.1"})])
def test_arp_scope(key, protected):
    from test_fortiadc_e18_actions import MaintenanceADC

    wire = MaintenanceADC()
    device = NS(protected_device=False, address="192.0.2.40", check_address=None)

    def check(module):
        module.check_scope(wire.query, wire, device, module.CounterAction(module.ARP, key),
                           NS(firmware="unmeasured"), protected)

    pin(refusal(api.Rejected, check, pc))


def test_dos_refused():
    req = NS(table=pc.DOS, key="vs-a", changes={}, endpoint_impact="vs-a")
    pin(refusal(api.Rejected, pc.target, req))
