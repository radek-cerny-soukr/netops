"""netops capture against the replies of the product history_capture (HTTPS bridge, proxy, server, engine, store).

The client checks every reply against its request; a reply that the real server makes must always pass. Only the SSH
transport is substituted (history_support); the client talks to a local MCP endpoint that forwards each call.
"""

import pytest

from history_support import SERIAL, exos, fortigate, history, structured  # noqa: F401
from netops_helper.overview import model
from test_capture_cli_outage import private_lock, run  # noqa: F401


@pytest.fixture
def serve(history, capsys):  # noqa: F811
    """Run the client against the product server; returns (code, result, calls, replies)."""
    def start(**values):
        replies = []

        def handler(name, args):
            replies.append(structured(history.call(name, args)))
            return replies[-1]

        code, result, calls, slept = run(handler, capsys, **values)
        assert slept == []
        return code, result, calls, replies

    return start


@pytest.mark.parametrize("names", [None, ["mac", "lldp"]], ids=["default-selection", "named"])
def test_a_complete_reply_of_the_server_is_complete(history, serve, names):  # noqa: F811
    history.configure(exos("exos-a", 10))
    code, result, calls, replies = serve(kinds=names)
    assert replies[0]["status"] == "complete" and len(calls) == 1
    assert (code, result["status"], result["issues"], result["targets"]) == (0, "complete", [], [])
    assert {item["kind"] for item in result["units"]} == (
        set(names) if names else {"interface", "counters", "mac", "arp4", "nd6", "lldp"})


def test_the_default_alias_with_a_named_kind_is_complete(history, serve):  # noqa: F811
    """RED before: the units of the expanded `default` were taken for kinds that were not requested."""
    history.configure(exos("exos-a", 10))
    code, result, _, replies = serve(kinds=["default", "route4"])
    # The per-target cap of 16 commands leaves the last kind for a continuation.
    assert [(item["kind"], item["reason"]) for item in replies[0]["pending"]] == [("lldp", "read_limit")]
    assert (code, result["status"], result["issues"]) == (0, "complete", [])
    assert {item["kind"] for item in result["units"]} == {"interface", "counters", "mac", "arp4", "nd6", "lldp",
                                                       "route4"}


@pytest.mark.parametrize("names, code", [(["mac", "poe"], 2), (["poe"], 1), (["default", "poe"], 2)],
                         ids=["with-a-stored-kind", "alone", "with-default"])
def test_a_named_kind_that_the_server_reports_missing_keeps_its_reason(history, serve, names, code):  # noqa: F811
    history.configure(exos("exos-a", 10))
    rc, result, _, _ = serve(kinds=names)
    assert (rc, result["issues"]) == (code, [])
    failed, = [item for item in result["units"] if item["status"] == "failed"]
    assert (failed["kind"], failed["reason"]) == ("poe", "source_limit")


def test_every_page_of_the_server_is_followed(history, serve):  # noqa: F811
    names = ["exos-%02d" % index for index in range(model.DEFAULT_LIMIT + 1)]
    history.configure(*(exos(name, 10 + index) for index, name in enumerate(names)))
    code, result, calls, replies = serve(kinds=["mac", "lldp"])
    assert [args.get("after") for _, args in calls] == [None, names[-2]]
    assert [len(reply["devices"]) for reply in replies] == [model.DEFAULT_LIMIT, 1]
    assert (code, result["status"], result["issues"]) == (0, "complete", [])
    assert sorted((item["target"], item["kind"]) for item in result["units"]) == sorted(
        (name, kind) for name in names for kind in ("mac", "lldp"))
    assert result["position"] == {"pages": 2, "next_after": None, "complete": True}


def test_units_repeated_by_a_continuation_are_captured_once(history, serve):  # noqa: F811
    """The per-target cap of 16 commands leaves units pending; the server repeats each in its continuation reply."""
    serials = tuple("S108ENTQ0000001%d" % index for index in range(8))
    command = "diagnose switch-controller switch-info port-stats "
    for serial in serials:  # derived: the real port statistics under a synthetic serial
        history.fortinet[command + serial] = history.fortinet[command + SERIAL].replace(SERIAL, serial)
    history.configure(fortigate("fg-lab", 20, serials=serials))
    code, result, calls, replies = serve(kinds=["interface", "counters"])
    first = {(item["kind"], item.get("managed_switch")) for item in replies[0]["devices"][0]["units"]}
    pending = [(item["kind"], item.get("managed_switch")) for item in replies[0]["pending"]]
    assert pending and set(pending) <= first and len(calls) == 1 + len(pending)
    repeated = [(item["kind"], item.get("managed_switch")) for reply in replies[1:]
                for item in reply["devices"][0]["units"]]
    assert repeated == pending
    assert (code, result["status"], result["issues"]) == (0, "complete", []), result
    keys = [(item["kind"], item.get("managed_switch")) for item in result["units"]]
    assert len(keys) == len(set(keys)) and set(keys) == first
