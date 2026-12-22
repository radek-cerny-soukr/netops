"""#23 N1: history_capture stores a counters read with conflicting rows only as a partial snapshot.

The real HTTPS bridge, proxy, server, engine and store (history_support); the SSH transport answers the real EXOS-VM
and cEOS counter tables, and the documented IOS layout, each with one more row of a port that disagrees.
"""

import pytest

from history_support import (CEOS_COUNTERS, EOS_IDENTITY, EXOS_ANSWERS, FIXTURES, HOST_KEY_PIN,  # noqa: F401
                             eos, exos, history, structured)
from test_history_capture import stored
from test_proxy_contracts import _device, _egress
from conftest import IDENTITY_FIXTURES

RX = "show ports rxerrors no-refresh"
IOS = ("Port Align-Err FCS-Err Xmit-Err Rcv-Err UnderSize OutDiscards\n"
       "Gi1/0/1 0 0 0 0 0 0\n"
       "Gi1/0/2 0 0 0 0 0 0\n")


def exos_rx(value):
    rc, text = EXOS_ANSWERS[RX]
    line = "1         A        0       0        0        0        0          0          0\n"
    assert line in text
    return rc, text.replace(line, line + "1         A        %s       0        0        0        0          0          0\n" % value)


def ceos(value):
    first = next(line for line in CEOS_COUNTERS.splitlines() if line.startswith("Et1 "))
    return 0, CEOS_COUNTERS.replace(first + "\n", first + "\nEt1 %s 0 0 0 0 0 0\n" % value)


def ios(value):
    return 0, IOS + "Gi1/0/1 0 %s 0 0 0 0\n" % value


def configure(history, profile, answer):
    if profile == "exos":
        history.configure(exos("switch-a", 10))
        history.answers[RX] = answer
    elif profile == "arista_eos":
        history.configure(eos("switch-a", 10))
        history.answers.update({"show version": (0, EOS_IDENTITY), "show interfaces counters errors": answer})
    else:
        device = _device({"ssh_platform": profile, "account_role": "read-only",
                          "enabled_queries": ["version", "interfaces_counters_errors"], "device_types": ["switch"],
                          "egress": dict(_egress(), addresses=["192.0.2.10"], tcp_ports=[22])}, platform=profile)
        device.update(name="switch-a", address="192.0.2.10", credential="reader-1", host_key_fingerprint=HOST_KEY_PIN)
        history.configure(device)
        history.answers.update({"show version": (0, (FIXTURES / "identity" / IDENTITY_FIXTURES.get(profile, f"{profile}.txt")).read_text()),
                                "show interfaces counters errors": answer})


def snapshots(history_dir):
    """The completed counters attempts (stored intents of these attempts are left out), oldest first."""
    return stored(history_dir)["counters"]


ANSWERS = {"exos": exos_rx, "arista_eos": ceos, "cisco_ios": ios, "cisco_xe": ios}


@pytest.mark.parametrize("value", ["0", "9"], ids=["equal", "conflict"])
@pytest.mark.parametrize("profile", sorted(ANSWERS))
def test_conflicting_counters_are_not_stored_as_a_complete_snapshot(history, profile, value):
    answer = ANSWERS[profile]
    configure(history, profile, answer("0"))
    first = structured(history.call("history_capture", {"targets": ["switch-a"], "kinds": ["counters"]}))
    assert first["status"] == "complete", first
    history.clock.advance(60)
    history.answers[RX if profile == "exos" else "show interfaces counters errors"] = answer(value)
    second = structured(history.call("history_capture", {"targets": ["switch-a"], "kinds": ["counters"]}))
    unit, = second["devices"][0]["units"]
    stored = snapshots(history.store)
    if value == "0":
        # Equal repeated rows: a complete snapshot as before.
        assert second["status"] == "complete" and unit["status"] == "ok", second
        assert [record["status"] for record in stored] == ["ok", "ok"]
        return
    assert unit["status"] == "partial" and unit["reason"] == "incomplete", unit
    assert second["status"] != "complete"
    # The latest complete snapshot (the base of a trend) is still the first one.
    assert [record["status"] for record in stored] == ["ok", "partial"]
    port = "1" if profile == "exos" else "Ethernet1" if profile == "arista_eos" else "GigabitEthernet1/0/1"
    row = next(row for row in stored[-1]["rows"] if row["port"] == port)
    assert row["crc"] is None
