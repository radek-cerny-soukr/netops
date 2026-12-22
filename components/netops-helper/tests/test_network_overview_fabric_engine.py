"""Fabric Engine overview over the real Helper bridge with a fake ACLI transport."""

from netops_core.plugins.xt.identity import fabric_engine_ssh

from test_fabric_engine_public import HOST_KEY, PIN, PLATFORM, VM, Wire
from test_network_overview import setup  # noqa: F401
from test_network_overview_eos import enrolled, overview


def test_overview_retains_identity_and_measured_port_state(setup, monkeypatch):
    target = enrolled("switch", 10, PLATFORM, ("version", "port_state"))
    target.update(host_key=HOST_KEY, host_key_fingerprint=PIN)
    setup.configure(target, extra_credentials={
        target["credential"]: {"kind": "password", "login": "observer", "value": "fixture-password"},
    })
    entry = VM["port_state"]
    wire = Wire(output={entry["command"]: entry["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    row, = overview(setup)
    assert row["status"] == "partial"
    assert row["version"] == "9.3.1.0"
    assert row["model"] == "5520-24T"
    assert {"name": "1/3", "read_ids": ["port_state"]} in row["interfaces"]["admin_up_down"]
    assert row["interfaces"]["with_errors"] is None
    assert {read["id"]: read["status"] for read in row["reads"]} == {"version": "ok", "port_state": "ok"}
