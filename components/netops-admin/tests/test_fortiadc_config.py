from __future__ import annotations

import json

import pytest

from fortinet_ssh_fixture import BLOB, PUBLIC_KEY
from netops_admin import execute, readiness
from netops_core import hostkey
from netops_admin.config import load_config
from netops_admin.errors import Rejected


def write_config(tmp_path, platform):
    path = tmp_path / "admin.json"
    path.write_text(json.dumps({
        "version": 1, "state_dir": str(tmp_path / "state"), "audit_file": str(tmp_path / "audit.log"),
        "devices": {"adc": {
            "platform": platform, "address": "192.0.2.50",
            "host_key_fingerprint": "SHA256:" + "A" * 43, "vault": str(tmp_path / "vault"),
            "credential": "adc-rw", "check_credential": "adc-ro"}},
    }), encoding="utf-8")
    return path


def test_config_accepts_fortiadc_devices(tmp_path):
    assert load_config(write_config(tmp_path, "fortiadc")).devices["adc"].platform == "fortiadc"


def test_config_still_refuses_unknown_platforms(tmp_path):
    with pytest.raises(Rejected):
        load_config(write_config(tmp_path, "cisco"))


def test_plan_apply_adapters_serve_fortiadc():
    from netops_admin import engine, plugin_host
    from netops_admin.fortinet_execution import exec_fortiadc
    from test_fortiadc_admin_runtime import Stub

    assert execute._adapter("fortiadc") is exec_fortiadc and readiness.execute._adapter("fortiadc") is exec_fortiadc
    snapshot = engine.adapter_for("fortiadc").load(exec_fortiadc.snapshot(Stub()), None)
    assert type(snapshot) is plugin_host.capability("planning", "fortiadc").Snapshot
    assert exec_fortiadc.COMPENSATING is True


def test_config_validates_public_host_key_against_fingerprint(tmp_path):
    path = write_config(tmp_path, "fortiadc")
    body = json.loads(path.read_text())
    device = body["devices"]["adc"]
    device["host_key"] = PUBLIC_KEY
    path.write_text(json.dumps(body))
    with pytest.raises(Rejected, match="does not match") as refused:
        load_config(path)
    assert refused.value.diagnostic == ("config.devices[].host_key", "ssh-public-key")
    device["host_key_fingerprint"] = hostkey.fingerprint_of(BLOB)
    path.write_text(json.dumps(body))
    assert load_config(path).devices["adc"].host_key == PUBLIC_KEY


def test_fortiadc_opt_in_enables_management_profiles_with_protected_interface(tmp_path):
    path = write_config(tmp_path, "fortiadc")
    body = json.loads(path.read_text())
    device = body["devices"]["adc"]
    device["opt_in"] = ["system interface", "router static", "system dns"]
    path.write_text(json.dumps(body))
    with pytest.raises(Rejected, match="need protected system interface"):
        load_config(path)
    device["protected"] = {"system interface": ["port1"]}
    path.write_text(json.dumps(body))
    assert load_config(path).devices["adc"].opt_in == tuple(device["opt_in"])
    device["opt_in"].append("firewall policy")
    path.write_text(json.dumps(body))
    with pytest.raises(Rejected) as refused:
        load_config(path)
    assert refused.value.diagnostic == ("config.devices[].opt_in", "opt-in")
