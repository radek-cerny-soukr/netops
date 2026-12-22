"""netops capture: every page of the authorized selection, one exact retry, configuration backups by policy."""

import itertools
import json
from types import SimpleNamespace

import httpx
import pytest

from netops import capture

ENDPOINT = "https://netops.example:8443/mcp"
IDS = itertools.count(1)


@pytest.fixture(autouse=True)
def private_lock(tmp_path, monkeypatch):
    # Every run takes its overlap lock in the test's own directory.
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))


def arguments(**values):
    return SimpleNamespace(**{"endpoint": ENDPOINT, "ca": None, "token_file": None, "kind": "state",
                              "target": None, "inventory_group": None, "kinds": None, "lock_file": None, **values})


def gateway(handler):
    """A JSON MCP endpoint; `handler(name, arguments)` answers tools/call with structured content."""
    calls = []

    def respond(request):
        incoming = json.loads(request.content)
        if "id" not in incoming:
            return httpx.Response(202)
        if incoming["method"] == "initialize":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"],
                                             "result": {"protocolVersion": capture.PROTOCOL}})
        name, args = incoming["params"]["name"], incoming["params"]["arguments"]
        calls.append((name, args, request.extensions.get("timeout", {}).get("read")))
        answer = handler(name, args)
        if name == "history_capture" and isinstance(answer, dict):
            # The Helper always sends the selection with its cursor; a page here without one is the last.
            answer.setdefault("selection", {"next_after": None})
        if answer is None:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"],
                                             "error": {"code": -32602, "message": "refused"}})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"], "result": {
            "content": [{"type": "text", "text": json.dumps(answer)}], "structuredContent": answer,
            "isError": False}})

    def factory(args, timeout):
        return httpx.Client(transport=httpx.MockTransport(respond), timeout=timeout)

    return calls, factory


def unit(kind, status="ok", **extra):
    # Every stored attempt has its own snapshot ID.
    return {"kind": kind, "status": status, "snapshot_id": "hs_%032x" % next(IDS), **extra}


def test_state_follows_every_page_and_retries_only_the_rate_limited_unit_once(capsys):
    def handler(name, args):
        assert name == "history_capture"
        if args.get("targets") == ["fg"]:
            return {"devices": [{"target": "fg", "units": [unit("mac", managed_switch="S108ENTF00000001")]}],
                    "pending": [], "selection": {"next_after": None}}
        if "after" not in args:
            return {"devices": [{"target": "exos", "units": [unit("interface"), unit("mac")]}],
                    "pending": [], "selection": {"next_after": "exos"}}
        return {"devices": [{"target": "fg", "units": [unit("interface")]}],
                "pending": [{"target": "fg", "kind": "mac", "managed_switch": "S108ENTF00000001",
                             "reason": "rate_limited", "retry_after_seconds": 30}],
                "selection": {"next_after": None}}

    calls, factory = gateway(handler)
    slept = []
    code = capture.main(arguments(inventory_group=["lab-a"], kinds=["interface", "mac"]), factory, slept.append)
    result = json.loads(capsys.readouterr().out)
    assert code == 0 and result["status"] == "complete"
    assert slept == [30]
    assert [args.get("after") for _, args, _ in calls[:2]] == [None, "exos"]
    assert calls[0][1]["inventory_groups"] == ["lab-a"] and calls[0][1]["kinds"] == ["interface", "mac"]
    assert calls[2][1] == {"targets": ["fg"], "kinds": ["mac"], "managed_switches": ["S108ENTF00000001"],
                           "inventory_groups": ["lab-a"],
                           "timeout_seconds": capture.STATE_TIMEOUT_SECONDS}
    assert calls[0][2] == capture.STATE_TIMEOUT_SECONDS + capture.STATE_HTTP_MARGIN_SECONDS
    assert len(calls) == 3 and len(result["units"]) == 4


def test_a_unit_over_the_cap_is_incomplete_without_a_retry_loop(capsys):
    def handler(name, args):
        # A unit over the per-target cap is reported in missing as required (never pending).
        return {"devices": [{"target": "exos", "units": [unit("interface")],
                             "missing": [{"kind": "counters", "reason": "source_limit", "required": True}]}],
                "pending": [{"target": "exos", "kind": "mac", "reason": "rate_limited", "retry_after_seconds": 600}],
                "selection": {"next_after": None}}

    calls, factory = gateway(handler)
    code = capture.main(arguments(), factory, lambda seconds: pytest.fail("no retry expected"))
    result = json.loads(capsys.readouterr().out)
    assert code == 2 and result["status"] == "incomplete" and len(calls) == 1
    assert {item["kind"]: item["reason"] for item in result["units"] if item["status"] == "failed"} == {
        "counters": "source_limit", "mac": "rate_limited"}


def test_read_limit_retries_local_and_managed_units_with_the_original_group(capsys):
    serials = ("S108ENTF00000001", "S108ENTF00000002")

    def handler(name, args):
        if "managed_switches" in args:
            selected = args["managed_switches"]
            details = {"managed_switch": selected[0]} if selected else {}
            return {"devices": [{"target": "fg", "units": [unit("mac", **details)]}]}
        if "after" not in args:
            return {"devices": [{"target": "exos", "units": [unit("mac")]}],
                    "selection": {"next_after": "exos"}}
        waiting = ({}, *({"managed_switch": serial} for serial in serials))
        return {"devices": [{"target": "fg", "status": "partial",
                             "units": [unit("mac", "failed", reason="read_limit", **details) for details in waiting]}],
                "pending": [{"target": "fg", "kind": "mac", "reason": "read_limit", **details} for details in waiting]}

    calls, factory = gateway(handler)
    assert capture.main(arguments(inventory_group=["lab-a"]), factory) == 0
    assert [args["managed_switches"] for _, args, _ in calls[2:]] == [[], [serials[0]], [serials[1]]]
    assert all(args["targets"] == ["fg"] and args["inventory_groups"] == ["lab-a"] for _, args, _ in calls[2:])
    assert len(json.loads(capsys.readouterr().out)["units"]) == 4


def test_config_backups_follow_policy_groups_and_one_busy_retry(capsys):
    busy = {"count": 0}

    def handler(name, args):
        if name == "helper_status":
            return {"aliases": ["edge", "core", "lab"]}
        if name == "target_scope":
            return {"edge": {"ssh_platform": "fortinet", "inventory_groups": ["lab-a"],
                             "read_inventory": {"config_access": ["read", "compare"]}},
                    "core": {"ssh_platform": "cisco_ios", "inventory_groups": ["lab-a"],
                             "read_inventory": {"config_access": ["read"]}},
                    "lab": {"ssh_platform": "exos", "read_inventory": {"config_access": ["read", "compare"]}},
                    }[args["target"]]
        assert name == "config_backup"
        if args["target"] == "edge" and not busy["count"]:
            busy["count"] += 1
            return {"status": "failed", "reason": "capture_busy", "retry_after_seconds": 30}
        return {"ok": True, "target": args["target"], "status": "ok", "snapshot_id": "cfg_" + "1" * 32}

    calls, factory = gateway(handler)
    slept = []
    code = capture.main(arguments(kind="config", inventory_group=["lab-a"]), factory, slept.append)
    result = json.loads(capsys.readouterr().out)
    backups = [(args["target"], args["platform"], timeout) for name, args, timeout in calls if name == "config_backup"]
    assert backups == [("edge", "fortinet", capture.CONFIG_HTTP_SECONDS)] * 2
    assert slept == [30]
    assert code == 2 and result["status"] == "incomplete"
    assert {item["target"]: item["status"] for item in result["units"]} == {"edge": "ok", "core": "failed"}
    assert next(item for item in result["units"] if item["target"] == "core")["reason"] == "policy_scope"


def test_a_refused_call_fails_the_run(capsys):
    calls, factory = gateway(lambda name, args: None)
    assert capture.main(arguments(), factory) == 1
    # A JSON-RPC refusal: the call did not run; nothing is stored, the run starts again next time.
    assert json.loads(capsys.readouterr().out) == {
        "kind": "state", "status": "failed", "units": [], "targets": [], "issues": ["page_refused"],
        "position": {"pages": 0, "next_after": None, "complete": False}}


def test_cli_parser_accepts_capture_and_refuses_kinds_for_config(monkeypatch, capsys):
    from netops import cli
    seen = {}
    monkeypatch.setattr(capture, "main", lambda args: seen.setdefault("args", args) and 0)
    monkeypatch.setattr("sys.argv", ["netops", "capture", "--endpoint", ENDPOINT, "--ca", "ca.pem",
                                     "--token-file", "token", "--kind", "state", "--target", "a", "--target", "b",
                                     "--kinds", "interface,mac"])
    cli.main()
    assert seen["args"].target == ["a", "b"] and seen["args"].kinds == ["interface", "mac"]
    monkeypatch.setattr("sys.argv", ["netops", "capture", "--endpoint", ENDPOINT, "--ca", "ca.pem",
                                     "--token-file", "token", "--kind", "config", "--kinds", "mac"])
    with pytest.raises(SystemExit):
        cli.main()


# ---- finding 8 of the H2 review ------------------------------------------------------------------------------


def test_a_required_missing_unit_makes_the_run_incomplete(capsys):
    """RED before: the explicitly named poe vanished and the run ended 0."""
    def handler(name, args):
        return {"status": "partial", "devices": [{"target": "exos", "status": "partial", "units": [unit("mac")],
                                                  "missing": [{"kind": "poe", "reason": "source_limit",
                                                               "required": True},
                                                              {"kind": "nd6", "reason": "unsupported_platform"}]}],
                "pending": [], "selection": {"next_after": None}}

    calls, factory = gateway(handler)
    code = capture.main(arguments(kinds=["mac", "poe"]), factory)
    result = json.loads(capsys.readouterr().out)
    assert code == 2 and result["status"] == "incomplete"
    assert {(item.get("kind"), item["status"], item.get("reason")) for item in result["units"]} == {
        ("mac", "ok", None), ("poe", "failed", "source_limit")}


def test_an_unverified_group_selection_is_incomplete(capsys):
    def handler(name, args):
        return {"devices": [{"target": "exos", "units": [unit("mac")]}], "pending": [],
                "selection": {"next_after": None, "unverified": 1}}

    calls, factory = gateway(handler)
    assert capture.main(arguments(inventory_group=["lab-a"]), factory) == 2
    assert json.loads(capsys.readouterr().out)["issues"] == ["group_unverified"]


def test_timeout_units_are_continued_and_captured_units_keep_their_result(capsys):
    def handler(name, args):
        if args.get("kinds") == ["lldp"]:
            return {"devices": [{"target": "exos", "units": [unit("lldp")]}], "pending": []}
        return {"devices": [{"target": "exos", "units": [unit("mac"), unit("lldp", "failed", reason="timeout")]}],
                "pending": [{"target": "exos", "kind": "lldp", "reason": "timeout"}],
                "selection": {"next_after": None}}

    calls, factory = gateway(handler)
    assert capture.main(arguments(), factory) == 0
    assert [args.get("kinds") for _, args, _ in calls] == [None, ["lldp"]]
    assert calls[1][1]["managed_switches"] == [] and calls[1][1]["targets"] == ["exos"]


def test_continuations_are_bounded_per_run(capsys, monkeypatch):
    monkeypatch.setattr(capture, "MAX_RETRIES", 2)

    def handler(name, args):
        if "managed_switches" in args:
            return {"devices": [{"target": "fg", "units": [unit("mac", managed_switch=args["managed_switches"][0])]}]}
        return {"devices": [{"target": "fg", "units": []}],
                "pending": [{"target": "fg", "kind": "mac", "managed_switch": "S108ENTF0000000%d" % index,
                             "reason": "read_limit"} for index in range(4)],
                "selection": {"next_after": None}}

    calls, factory = gateway(handler)
    assert capture.main(arguments(), factory) == 2
    result = json.loads(capsys.readouterr().out)
    assert len(calls) == 3
    assert sorted(item.get("reason", "") for item in result["units"] if item["status"] == "failed") == [
        "retry_limit", "retry_limit"]
    assert result["targets"] == [{"target": "fg", "status": "failed", "reason": "no_units"}]


def test_two_runs_of_the_same_kind_never_overlap(capsys, tmp_path):
    import fcntl
    import os
    path = tmp_path / ("netops-capture-state-%d.lock" % os.getuid())
    holder = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        calls, factory = gateway(lambda name, args: pytest.fail("a second run must not call the Helper"))
        assert capture.main(arguments(), factory) == 1
        assert json.loads(capsys.readouterr().out) == {"kind": "state", "status": "failed", "units": [],
                                                       "reason": "capture_running"}
        # A configuration run has its own lock.
        calls, factory = gateway(lambda name, args: {"aliases": []} if name == "helper_status" else None)
        assert capture.main(arguments(kind="config"), factory) == 2
    finally:
        os.close(holder)
    capsys.readouterr()
    calls, factory = gateway(lambda name, args: {"devices": [{"target": "a", "units": [unit("mac")]}]})
    assert capture.main(arguments(), factory) == 0


@pytest.mark.parametrize("continuation", [False, True], ids=["first-page", "continuation"])
def test_a_failed_target_with_a_stored_unit_is_never_complete(capsys, continuation):
    def handler(name, args):
        if continuation and "managed_switches" not in args:
            return {"status": "partial", "devices": [{"target": "exos", "status": "partial",
                                                      "units": [unit("mac", "failed", reason="read_limit")]}],
                    "pending": [{"target": "exos", "kind": "mac", "reason": "read_limit"}],
                    "selection": {"next_after": None}}
        return {"status": "partial", "devices": [{"target": "exos", "status": "failed", "reason": "internal_error",
                                                  "units": [unit("mac")]}],
                "pending": [], "selection": {"next_after": None}}

    calls, factory = gateway(handler)
    assert capture.main(arguments(), factory) == 2
    assert len(calls) == (2 if continuation else 1)
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "incomplete"
    assert result["targets"] == [{"target": "exos", "status": "failed", "reason": "internal_error"}]
    assert [item["status"] for item in result["units"]] == ["ok"]


def test_a_continuation_rate_limited_again_is_continued_while_the_limit_allows(capsys):
    """H2-r2 finding 8 (RED: the run ended after the second call): read_limit, then rate_limited for 3 s, then ok."""
    answers = iter([
        {"devices": [{"target": "exos", "status": "partial", "units": [unit("lldp", "failed", reason="rate_limited")]}],
         "pending": [{"target": "exos", "kind": "lldp", "reason": "rate_limited", "retry_after_seconds": 3}]},
        {"devices": [{"target": "exos", "status": "complete", "units": [unit("lldp")]}], "pending": []},
    ])
    waits = []

    def handler(name, args):
        if args.get("kinds") == ["lldp"]:
            return next(answers)
        return {"devices": [{"target": "exos", "status": "partial",
                             "units": [unit("mac"), unit("lldp", "failed", reason="read_limit")]}],
                "pending": [{"target": "exos", "kind": "lldp", "reason": "read_limit"}],
                "selection": {"next_after": None}}

    calls, factory = gateway(handler)
    assert capture.main(arguments(), factory, sleep=waits.append) == 0
    assert [args.get("kinds") for _, args, _ in calls] == [None, ["lldp"], ["lldp"]]
    assert waits == [3]
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "complete" and all(item["status"] == "ok" for item in result["units"])


def test_rate_limited_continuations_stop_at_the_wait_bound(capsys, monkeypatch):
    monkeypatch.setattr(capture, "MAX_RETRY_WAIT_SECONDS", 5)
    waits = []

    def handler(name, args):
        return {"devices": [{"target": "exos", "status": "partial", "units": [unit("lldp", "failed")]}],
                "pending": [{"target": "exos", "kind": "lldp", "reason": "rate_limited", "retry_after_seconds": 3}],
                "selection": {"next_after": None}}

    calls, factory = gateway(handler)
    assert capture.main(arguments(), factory, sleep=waits.append) == 1
    assert waits == [3] and len(calls) == 2
    units = json.loads(capsys.readouterr().out)["units"]
    assert [{name: value for name, value in item.items() if name != "snapshot_id"} for item in units] == [
        {"target": "exos", "kind": "lldp", "status": "failed", "reason": "retry_limit", "trend": False}]
