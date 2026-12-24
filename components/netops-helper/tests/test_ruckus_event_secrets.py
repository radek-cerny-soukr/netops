"""Secrets inside Ruckus Unleashed events: the scripted PTY, ssh_read, the triages and the proxy, on every public form
of the result.

The captures are real (fixtures/ruckus_wireless_inventory and ruckus_wireless_mesh); the secret lines are synthetic, no
capture holds one.
"""

import json
import re
from pathlib import Path

import pytest

from conftest import _relay_tool_result
from history_support import exos, history, structured  # noqa: F401 (fixture)
from netops_core.plugins.ru.disclosure import ruckus_redaction
from netops_helper import disclosure, engine, read_visibility
from netops_helper.sanitize import redact_device_log
from test_history_capture import records
from test_wireless_inventory_ruckus import CLIENT_MAC, _clean_state, read, target, unleashed  # noqa: F401 (fixture)
import test_wireless_mesh_ruckus as mesh
import test_wireless_path_ruckus as path
from test_wireless_path_ruckus import public  # noqa: F401 (fixture)

FIXTURES = Path(__file__).parent / "fixtures"
CAPTURES = {
    "events": "ruckus_wireless_inventory/show_events.out",
    "events_activities": "ruckus_wireless_mesh/show_events-activities.out",
    "client_detail": "ruckus_wireless_inventory/show_current_active_clients_mac_CLIENT.out",
}
LABELS = ("Password", "Passphrase", "RW Community", "Shared Secret")
PROBE = ("  Password= synthetic-canary\n  Passphrase = synthetic-canary\n"
         "  RW Community= synthetic-canary\n  Shared Secret= synthetic-canary\n")
CASES = [(query, label, separator, place) for query in CAPTURES for label in LABELS for separator in "=:"
         for place in ("message", "line")]


def parameters(query):
    return {"mac": CLIENT_MAC} if query == "client_detail" else {}


def capture(query):
    return (FIXTURES / CAPTURES[query]).read_text(encoding="utf-8").rstrip("\n") + "\n"


def event(*message):
    """One event in the layout of the capture with this message, after the last event of the listing."""
    return ("  Activity:\n    Date/Time= 2026/10/08 08:30:00\n    Severity= High\n    User=\n"
            + "".join("    %s\n" % line for line in message))


def forms(query, result):
    """Every public form: the raw text, the parsed table with nested events, and both forms the proxy relays."""
    assert result["ok"] is True and result["next_offset"] is None, result
    relayed = _relay_tool_result("ssh_read", result)
    events = result["wifi"]["events" if query == "client_detail" else "records"]
    return events, [result["untrusted_device_output"], json.dumps(result["wifi"]), repr(result), *map(json.dumps, relayed)]


@pytest.mark.parametrize("query", CAPTURES)
def test_the_parity_probe_leaves_no_value(wire, monkeypatch, query):
    unleashed(monkeypatch, [capture(query) + PROBE], [])
    _events, public = forms(query, read(target(query), query, parameters(query)))
    assert not [form for form in public if "synthetic-canary" in form]
    for label in LABELS:
        assert label in public[0]


@pytest.mark.parametrize(("query", "label", "separator", "place"), CASES)
def test_a_labelled_value_of_an_event_is_masked_to_the_end_of_the_line(wire, monkeypatch, query, label, separator, place):
    value = "synthetic-%s-%s tail-%s" % (label.replace(" ", "-").lower(), place, place)
    secret = "%s%s %s" % (label, separator, value)
    message = ("Activities= Client host-14 joined, " + secret,) if place == "message" else (
        "Activities= Client host-14 joined", secret)
    unleashed(monkeypatch, [capture(query) + event(*message)], [])
    events, public = forms(query, read(target(query), query, parameters(query)))
    assert not [form for form in public if "synthetic-" in form or "tail-" in form]
    assert (events[-1]["time"], events[-1]["severity"]) == ("2026-10-08T08:30:00", "High")
    assert "Client host-14 joined" in events[-1]["message"]
    assert events[-1]["message"].endswith("%s%s <REDACTED>" % (label, separator))


@pytest.mark.parametrize("query", CAPTURES)
def test_other_event_text_stays_and_strict_hides_the_probe(wire, monkeypatch, query):
    kept = "Activities= Admin changed password from 192.0.2.1"
    unleashed(monkeypatch, [capture(query) + event(kept)], [])
    events, public = forms(query, read(target(query), query, parameters(query)))
    assert events[-1]["message"] == kept and kept in public[0]
    unleashed(monkeypatch, [capture(query) + PROBE], [])
    with disclosure.use(disclosure.Input({"schema": "netops-security-modes-1", "disclosure": "strict"})):
        strict = read_visibility.ssh_read(target(query), "wire-test", "ruckus_unleashed", query,
                                          parameters(query) or None, 0, 48_000, None)
    assert "synthetic-canary" not in repr(strict)


def test_masking_twice_changes_nothing_and_other_platforms_keep_their_rules():
    text = "2026/10/08 08:30:00 AP host-14 Password = one two\nRO Community: three\nchanged password from 192.0.2.1\n"
    masked = redact_device_log(text, platform="ruckus_unleashed")
    assert masked == ("2026/10/08 08:30:00 AP host-14 Password = <REDACTED>\nRO Community: <REDACTED>\n"
                      "changed password from 192.0.2.1\n")
    assert redact_device_log(masked, platform="ruckus_unleashed") == masked
    assert "three" in redact_device_log(text)


# -- the triages read the same texts without ssh_read ----------------------------------------------------------------
# the proxy rewrites the marker of the engine after some labels
MASKED = re.compile(r"[ \t]*(?:<REDACTED>|\[REDACTED\])\Z")


@pytest.mark.parametrize("separator", "=:")
@pytest.mark.parametrize("label", LABELS)
def test_wifi_triage_masks_a_labelled_value_of_a_client_event(public, wire, monkeypatch, label, separator):  # noqa: F811
    message = "Activities= Client host-14 joined, %s%s synthetic-first tail-second" % (label, separator)
    path.unleashed(monkeypatch, path.triage_answers(**{
        "show current-active-clients mac " + CLIENT_MAC: capture("client_detail") + event(message)}), [])
    result = public()("wifi_triage", target="r610", mac=CLIENT_MAC)
    (shown,) = result["chain"]["events"]["timeline"]
    assert "synthetic-first" not in json.dumps(result) and "tail-second" not in json.dumps(result)
    assert MASKED.sub("*", shown["message"]) == "Activities= Client host-14 joined, %s%s*" % (label, separator)
    assert (shown["time"], shown["severity"]) == ("2026-10-08T08:30:00", "High")
    assert "client_detail" in result["checked"]


@pytest.mark.parametrize("query", ["events", "events_activities"])
def test_triage_health_masks_the_event_lines_it_could_not_read(public, wire, monkeypatch, query):  # noqa: F811
    queries = {name: command for name, command in mesh.QUERIES.items() if name != "events_activities"}
    queries[query] = {"events": "show events", "events_activities": "show events-activities"}[query]
    answers = {command: mesh.capture(command) for name, command in queries.items() if name != query}
    # a line outside an activity is listed as unparsed text
    answers[queries[query]] = capture(query) + "".join(
        "  Client host-14 joined, %s= synthetic-first tail-second\n" % label for label in LABELS)
    path.unleashed(monkeypatch, answers, [])
    result = public(queries=queries)("triage_health", target="r610")
    lines = result["coverage"][query]["unparsed_lines_text"]
    assert "synthetic-first" not in json.dumps(result) and "tail-second" not in json.dumps(result)
    assert [MASKED.sub("*", line).strip() for line in lines] == [
        "Client host-14 joined, %s=*" % label for label in LABELS]


# -- the client list prints the events after its clients -------------------------------------------------------------
CLIENTS = "show current-active-clients all"
CLIENT_LISTS = ("ruckus_wireless_inventory/show_current_active_clients_all.out",
                "ruckus_wireless_path/ruckus-show_current_active_clients_all.out",
                "real/ruckus_history_20261127/clients.out")
STRICT = {"schema": "netops-security-modes-1", "disclosure": "strict"}
STANDARD = {"schema": "netops-security-modes-1", "disclosure": "standard"}


def client_list(name=CLIENT_LISTS[0]):
    return (FIXTURES / name).read_text(encoding="utf-8").rstrip("\n") + "\n"


def client_list_with_secrets(separator="="):
    """The capture (its event block is empty) with one event per label; the values have two words."""
    text = client_list()
    assert text.endswith("Last 300 Events/Activities:\n")
    return text + "".join(event("Activities= Client host-14 joined, %s%s synthetic-first tail-second" % (label, separator))
                          for label in LABELS)


def leaked(value):
    return [word for word in ("synthetic-first", "tail-second") if word in json.dumps(value)]


@pytest.mark.parametrize("mode", [STANDARD, STRICT], ids=["standard", "strict"])
@pytest.mark.parametrize("separator", "=:")
def test_the_client_list_masks_its_events_and_keeps_its_clients(public, wire, monkeypatch, separator, mode):  # noqa: F811
    path.unleashed(monkeypatch, path.triage_answers(**{CLIENTS: client_list_with_secrets(separator)}), [])
    with disclosure.use(disclosure.Input(mode)):
        result = public()("ssh_read", target="r610", platform="ruckus_unleashed", query="clients")
    assert result["ok"] is True and leaked(result) == []
    if mode is STANDARD:
        assert result["wifi"]["client_count"] == 13 and result["wifi"]["complete"] is True
        assert [MASKED.sub("*", item["message"]) for item in result["wifi"]["events"]] == [
            "Activities= Client host-14 joined, %s%s*" % (label, separator) for label in LABELS]


@pytest.mark.parametrize("name", CLIENT_LISTS)
def test_the_event_rule_leaves_a_real_client_list_byte_for_byte(wire, monkeypatch, name):
    def answer():
        unleashed(monkeypatch, [client_list(name)], [])
        engine._SSH_PAGE_CACHE.clear()
        return read(target("clients"), "clients")

    masked = answer()
    monkeypatch.setattr(ruckus_redaction, "redact_client_events", lambda text: text)
    assert masked["ok"] is True and masked["wifi"]["client_count"] > 0
    assert json.dumps(masked) == json.dumps(answer())


def test_the_event_rule_does_not_reach_the_clients():
    client = "  Clients:\n    Host Name= my password: one two\n"
    block = "Last 300 Events/Activities:\n    Activities= password: %s\n"
    assert ruckus_redaction.redact_client_events(client + block % "one two") == client + block % "<REDACTED>"
    assert ruckus_redaction.redact_client_events(client) == client


def test_the_shared_triage_read_masks_the_events_of_the_client_list(wire, monkeypatch):
    """`wifi_triage` by IP and `history_capture` both take the client list from this read."""
    path.unleashed(monkeypatch, {CLIENTS: client_list_with_secrets()}, [])
    result = engine.triage_wifi_read(target("clients"), "ruckus_unleashed", "clients")
    assert result["ok"] is True and leaked(result) == []


def test_wifi_triage_by_ip_and_locate_return_no_event_of_the_client_list(public, wire, monkeypatch):  # noqa: F811
    path.unleashed(monkeypatch, path.triage_answers(**{CLIENTS: client_list_with_secrets()}), [])
    result = public()("wifi_triage", target="r610", ip="198.51.100.6")
    assert "clients" in result["checked"] and result["client"]["mac"] == CLIENT_MAC and leaked(result) == []

    text = client_list(CLIENT_LISTS[1]) + event("Activities= joined, RW Community= synthetic-first tail-second")
    path.home(monkeypatch, wire, ruckus_answers={CLIENTS: text})
    found = public()("locate_endpoint", targets=["r610", "switch-a", "switch-b"], endpoint=path.HOME_CLIENT)
    assert found["wireless"]["status"] == "associated" and leaked(found) == []


def test_history_capture_neither_returns_nor_stores_an_event_of_the_client_list(history, monkeypatch):  # noqa: F811
    device = exos("controller", 10)
    device["platform"] = device["helper"]["ssh_platform"] = "ruckus_unleashed"
    device["helper"].update(account_role="admin-bounded", role_boundary="catalogue", device_types=[],
                            enabled_queries=["system_info", "clients"])
    device["legacy_ssh"] = "rsa-sha1"
    history.configure(device)
    unleashed(monkeypatch, [client_list_with_secrets()], [])
    result = structured(history.call("history_capture", {"kinds": ["wifi_clients"]}))
    unit, = result["devices"][0]["units"]
    assert (unit["status"], unit["row_count"]) == ("ok", 13) and leaked(result) == []
    kept = records(history.store)
    assert kept["wifi_clients"] and leaked(kept) == []
