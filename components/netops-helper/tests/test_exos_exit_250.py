"""EXOS ends some complete show commands with exit status 250; see docs/read-only-accounts.md."""
from pathlib import Path

import pytest

import netops_helper.engine as engine
from netops_helper import normalization
from conftest import _target
from support.capture_sets import complete_sets

REAL = Path(__file__).parent / "fixtures/real/exos"
DIRS = complete_sets(REAL)
NAMES = ("vlan_details", "interface_details", "ipv6_route_summary")


def _read_with(monkeypatch, platform, query, rc, body):
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine, "_verified_read", lambda *a, **kw: (rc, body))
    return engine.ssh_read(_target(platform, query), platform, query, {}, 0, 48000)


@pytest.mark.parametrize("directory", DIRS, ids=lambda path: path.name)
@pytest.mark.parametrize("name", NAMES)
def test_real_output_with_status_250_is_ok_with_a_warning(directory, name):
    text = (directory / f"{name}.txt").read_text()
    assert text.strip()
    assert normalization.exos_exit_250("extreme_exos", 250, text)
    assert normalization.output_status(text, rc=250, profile="extreme_exos") == "ok"


@pytest.mark.parametrize("directory", DIRS, ids=lambda path: path.name)
def test_ssh_read_accepts_complete_real_output_with_status_250(monkeypatch, directory):
    text = (directory / "ipv6_route_summary.txt").read_text()
    answer = _read_with(monkeypatch, "extreme_exos", "ipv6_route_summary", 250, text)
    assert answer["ok"] is True
    assert answer["rc"] == 250
    # Raw catalogue output has no adapter yet, so a plain rc 0 read is "unparsed" too.
    assert answer["status"] == _read_with(monkeypatch, "extreme_exos", "ipv6_route_summary", 0, text)["status"] != "transport_error"
    assert answer["normalized"]["warnings"] == ["exit_status_250"]


@pytest.mark.parametrize("body", [
    "%% Invalid input detected at '^' marker.\n",
    "Vlan: x\nError: something failed\n",
    "Invalid input\n",
    "Incomplete command\n",
])
def test_status_250_with_an_error_mark_is_a_cli_error(monkeypatch, body):
    assert not normalization.exos_exit_250("extreme_exos", 250, body)
    answer = _read_with(monkeypatch, "extreme_exos", "ipv6_route_summary", 250, body)
    assert answer["ok"] is False
    assert answer["error_code"] == "device_cli_error"
    assert "exit_status_250" not in answer["normalized"]["warnings"]


def test_empty_output_with_status_250_fails(monkeypatch):
    assert not normalization.exos_exit_250("extreme_exos", 250, " \n")
    answer = _read_with(monkeypatch, "extreme_exos", "ipv6_route_summary", 250, "\n")
    assert answer["ok"] is False
    assert answer["error_code"] == "device_cli_error"
    assert answer["status"] == "transport_error"


def test_other_profiles_do_not_normalize_status_250(monkeypatch):
    text = (DIRS[0] / "ipv6_route_summary.txt").read_text()
    for profile in ("cisco_ios", "linux", "fortinet", None):
        assert not normalization.exos_exit_250(profile, 250, text)
        assert normalization.output_status(text, rc=250, profile=profile) == "transport_error"
    answer = _read_with(monkeypatch, "linux", "hostname", 250, "host\n")
    assert "exit_status_250" not in str(answer.get("normalized", {}).get("warnings"))


# X435-8P-4S and X440G2-12p-10G4 (33.7.1.6-patch1-11): the switch answered and refused the command;
# the reply said transport_error although the transport worked. The LACP text is the reply quoted in the re-test.
REFUSALS = {
    "ipv6_neighbor_address": ((REAL / "exosvm_33.6.1.14/ipv6_neighbor_address.txt").read_text(),
                              {"address": "2001:db8:1::1"}),
    "lacp_member": ("Error: LACP member-port does not exist\n", {"interface": "1"}),
}


@pytest.mark.parametrize("query", sorted(REFUSALS))
def test_cli_refusal_with_status_250_is_not_a_transport_error(monkeypatch, query):
    from dataclasses import replace

    body, parameters = REFUSALS[query]
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine, "_verified_read", lambda *a, **kw: (250, body))
    auth = replace(_target("extreme_exos", query),
                   read_inventory={"interfaces": ["1"], "addresses": ["2001:db8:1::1"]})
    answer = engine.ssh_read(auth, "extreme_exos", query, parameters, 0, 48000)
    assert answer["ok"] is False and answer["rc"] == 250
    assert answer["error_code"] == "device_cli_error"
    # The status of the other CLI refusals that are neither a permission nor an unsupported command (NX-OS and
    # IOS XE operational reads): the device answered with text that is no result.
    assert answer["status"] == "unparsed"
    assert answer.get("complete") is not True and answer["normalized"]["coverage"]["complete"] is False
