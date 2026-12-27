"""netops capture: every page of the authorized selection, one exact retry, configuration backups by policy."""

import itertools
import json
from types import SimpleNamespace

import httpx
import pytest

from netops import capture
from netops_helper import engine
from history_support import exos, history, structured  # noqa: F401
from support import result_schema
from test_capture_cli_outage import device, page, unit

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
        if answer is None:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"],
                                             "error": {"code": -32602, "message": "refused"}})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"], "result": {
            "content": [{"type": "text", "text": json.dumps(answer)}], "structuredContent": answer,
            "isError": False}})

    def factory(args, timeout):
        return httpx.Client(transport=httpx.MockTransport(respond), timeout=timeout)

    return calls, factory


def test_state_follows_every_page_and_retries_only_the_rate_limited_unit_once(capsys):
    def handler(name, args):
        assert name == "history_capture"
        if args.get("targets") == ["fg"]:
            return page(device("fg", unit("mac", managed_switch="S108ENTF00000001")))
        if "after" not in args:
            return page(device("exos", unit("interface"), unit("mac")), next_after="exos")
        return page(device("fg", unit("interface"), status="partial"), matched=2,
                    pending=[{"target": "fg", "kind": "mac", "managed_switch": "S108ENTF00000001",
                              "reason": "rate_limited", "retry_after_seconds": 30}])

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


@pytest.mark.parametrize("failed_call", [0, 1, None])
def test_state_retention_failure_on_page_or_retry_keeps_confirmed_units(capsys, failed_call):
    replies = [
        page(device("sw", unit("mac"), status="partial"),
             pending=[{"target": "sw", "kind": "lag", "reason": "read_limit"}]),
        page(device("sw", unit("lag"))),
    ]
    for index, reply in enumerate(replies):
        reply["retention"] = {"ok": index != failed_call}
    code, result, calls, _ = run_capture(lambda *_: replies.pop(0), capsys)
    assert len(calls) == len(result["units"]) == 2
    assert all(item["snapshot_id"] and item["status"] == "ok" for item in result["units"])
    if failed_call is None:
        assert (code, result["status"], result["issues"]) == (0, "complete", [])
    else:
        assert (code, result["status"], result["issues"]) == (2, "incomplete", ["retention_failed"])


def test_state_retention_failure_without_data_still_fails(capsys):
    reply = dict(page(device("sw", unit("mac", "failed"))), retention={"ok": False})
    code, result, _, _ = run_capture(lambda *_: reply, capsys)
    assert (code, result["status"], result["issues"]) == (1, "failed", ["retention_failed"])


def test_a_unit_over_the_cap_is_incomplete_without_a_retry_loop(capsys):
    def handler(name, args):
        # A unit over the per-target cap is reported in missing as required (never pending).
        missing = [{"kind": "counters", "reason": "source_limit", "required": True}]
        return page(device("exos", unit("interface"), status="partial", missing=missing),
                    pending=[{"target": "exos", "kind": "mac", "reason": "rate_limited", "retry_after_seconds": 600}])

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
            return page(device("fg", unit("mac", **details)))
        if "after" not in args:
            return page(device("exos", unit("mac")), next_after="exos")
        waiting = ({}, *({"managed_switch": serial} for serial in serials))
        attempts = [unit("mac", "failed", reason="read_limit", **details) for details in waiting]
        return page(device("fg", *attempts), matched=2,
                    pending=[{"target": "fg", "kind": "mac", "reason": "read_limit", **details} for details in waiting])

    calls, factory = gateway(handler)
    assert capture.main(arguments(inventory_group=["lab-a"]), factory) == 0
    assert [args["managed_switches"] for _, args, _ in calls[2:]] == [[], [serials[0]], [serials[1]]]
    assert all(args["targets"] == ["fg"] and args["inventory_groups"] == ["lab-a"] for _, args, _ in calls[2:])
    assert len(json.loads(capsys.readouterr().out)["units"]) == 4


def backup_reply(args):
    return {"ok": True, **args, "status": "complete", "history_retained": True, "snapshot_id": "cfg_%032x" % next(IDS)}


def test_config_retention_failure_preserves_backup_receipt(capsys):
    def handler(name, args):
        if name == "target_scope":
            return {"target": "sw", "ssh_platform": "exos", "read_inventory": {"config_access": ["read", "compare"]}}
        return dict(backup_reply(args), retention={"ok": False})

    code, result, _, backups = run_capture(handler, capsys, kind="config", target=["sw"])
    assert (code, result["status"], result["issues"]) == (2, "incomplete", ["retention_failed"])
    assert backups == ["sw"]
    stored, = result["units"]
    assert stored["status"] == "ok" and stored["snapshot_id"]


def run_capture(handler, capsys, **options):
    calls, factory = gateway(handler)
    code = capture.main(arguments(**options), factory)
    result = json.loads(capsys.readouterr().out)
    backups = [args["target"] for name, args, _ in calls if name == "config_backup"]
    return code, result, calls, backups


def record_config_reads(monkeypatch, *devices):
    reads = []

    def retain(auth, platform, section, include_all, **options):
        assert platform == "exos" and include_all and options["persist"]
        reads.append(auth.alias)
        return {"history_retained": True, "configuration_complete": True, "snapshot_id": "cfg_%032x" % next(IDS)}

    for device in devices:
        device["helper"]["read_inventory"]["config_access"] = ["read", "compare"]
    monkeypatch.setattr(engine, "_config_read", retain)
    return reads


@pytest.mark.parametrize("kind", ["config", "state"])
@pytest.mark.parametrize("targets, groups, expected, rc", [
    (None, None, ["core", "edge"], 0),
    (None, ["west"], ["edge"], 0),
    (None, ["west", "all"], ["core", "edge"], 0),
    (None, ["typo"], [], 1),
    (None, ["west", "typo"], ["edge"], 2),
    (["edge"], ["west"], ["edge"], 0),
    (["edge"], ["west", "typo"], ["edge"], 2),
])
def test_inventory_selection_through_helper(history, monkeypatch, capsys, kind, targets, groups, expected, rc):  # noqa: F811
    """Use the Helper's status, scope, backup and history replies with a substitute configuration reader."""
    core = exos("core", 10, groups=["all", "east"])
    edge = exos("edge", 11, groups=["all", "west"])
    if kind == "config":
        reads = record_config_reads(monkeypatch, core, edge)
    history.configure(core, edge)

    def handler(name, args):
        return structured(history.call(name, args))

    code, result, calls, backups = run_capture(handler, capsys, kind=kind, target=targets,
                                               inventory_group=groups, kinds=["mac"] if kind == "state" else None)
    assert code == rc, result
    assert [item["target"] for item in result["units"]] == expected
    assert len({item["snapshot_id"] for item in result["units"]}) == len(expected)
    if kind == "config":
        assert reads == backups == expected
        assert [name for name, _, _ in calls].count("helper_status") == (0 if targets else 1)
        if not targets:
            assert result["invalid_target_count"] == 0
    field = "unknown_inventory_groups" if kind == "state" else "unmatched_inventory_groups"
    missing = ["typo"] if "typo" in (groups or []) else []
    assert result.get(field, []) == missing
    assert result["issues"] == ([field] if missing else [])


@pytest.mark.parametrize("targets, groups, expected, rc", [
    (None, ["west"], ["edge"], 0),
    (None, ["east"], [], 1),
    (None, None, ["edge"], 0),
    (["core", "edge"], ["west"], ["edge"], 0),
    (["core"], ["east"], [], 2),
    (["core"], None, [], 2),
    (["core", "edge"], None, ["edge"], 2),
])
def test_null_platform_through_helper(history, monkeypatch, capsys, targets, groups, expected, rc):  # noqa: F811
    core = exos("core", 10, enabled=[], groups=["east"])
    core["helper"]["ssh_platform"] = None
    edge = exos("edge", 11, groups=["west"])
    reads = record_config_reads(monkeypatch, core, edge)
    history.configure(core, edge)

    def handler(name, args):
        reply = structured(history.call(name, args))
        if name == "target_scope" and args["target"] == "core":
            assert reply["ssh_platform"] is None
            assert set(reply["read_inventory"]["config_access"]) == {"read", "compare"}
        return reply

    code, result, calls, backups = run_capture(handler, capsys, kind="config", target=targets, inventory_group=groups)
    assert [args["target"] for name, args, _ in calls if name == "target_scope"] == (targets or ["core", "edge"])
    assert reads == backups == expected
    assert code == rc, result
    assert "unmatched_inventory_groups" not in result
    assert [item["target"] for item in result["units"] if item["status"] == "ok"] == expected
    failed = [item for item in result["units"] if item["status"] == "failed"]
    if groups == ["west"]:
        assert not failed and result["skipped"] == result["issues"] == []
    elif targets:
        assert failed == [{"target": "core", "kind": "config", "status": "failed", "reason": "policy_scope"}]
        assert result["skipped"] == [] and result["issues"] == ["policy_scope"]
    else:
        assert not failed and result["skipped"] == [{"target": "core", "reason": "policy_scope"}]
        assert result["issues"] == ([] if expected else ["no_authorized_targets"])


@pytest.mark.parametrize("groups, rc", [(["typo"], 1), (["west", "typo"], 2)])
def test_explicit_config_policy_with_unmatched_group(history, capsys, groups, rc):  # noqa: F811
    history.configure(exos("core", 10, groups=["west"]))

    def handler(name, args):
        assert name == "target_scope"
        return structured(history.call(name, args))

    code, result, _, backups = run_capture(handler, capsys, kind="config", target=["core"], inventory_group=groups)
    assert result["unmatched_inventory_groups"] == ["typo"]
    failed = {"target": "core", "kind": "config", "status": "failed", "reason": "policy_scope"}
    assert result["units"] == ([failed] if "west" in groups else [])
    assert result["issues"] == (["policy_scope"] if "west" in groups else []) + ["unmatched_inventory_groups"]
    assert not backups and not result["skipped"]
    assert code == rc, result


def test_explicit_config_group_only_matches_inspected_targets(capsys):
    def handler(name, args):
        assert name == "target_scope" and args == {"target": "edge"}
        return {**args, "ssh_platform": "exos", "inventory_groups": ["west"]}

    code, result, _, backups = run_capture(handler, capsys, kind="config", target=["edge"], inventory_group=["east"])
    assert (code, backups, result["units"]) == (1, [], [])
    assert result["unmatched_inventory_groups"] == ["east"] and "unknown_inventory_groups" not in result


@pytest.mark.parametrize("groups", [None, ["west"]])
@pytest.mark.parametrize("access", [[], ["read"], ["compare"]])
@pytest.mark.parametrize("targets, allow_edge, expected, rc", [
    (None, True, ["edge"], 0), (None, False, [], 1),
    (["core"], True, [], 2), (["edge", "core"], True, ["edge"], 2),
])
def test_config_policy_after_group_filter(capsys, groups, access, targets, allow_edge, expected, rc):
    def handler(name, args):
        if name == "helper_status":
            return {"target_aliases": ["edge", "core", "edge"], "invalid_target_count": 0}
        if name == "target_scope":
            rights = ["read", "compare"] if allow_edge and args["target"] == "edge" else access
            return {**args, "ssh_platform": "exos", "inventory_groups": ["west"],
                    "read_inventory": {"config_access": rights} if rights else {}}
        assert name == "config_backup"
        return backup_reply(args)

    code, result, calls, backups = run_capture(handler, capsys, kind="config", target=targets, inventory_group=groups)
    assert backups == expected
    assert [args["target"] for name, args, _ in calls if name == "target_scope"] == sorted(targets or ["core", "edge"])
    assert code == rc, result
    if targets:
        assert all(name != "helper_status" for name, _, _ in calls)
        assert result["skipped"] == []
        assert [item for item in result["units"] if item["status"] == "failed"] == [
            {"target": "core", "kind": "config", "status": "failed", "reason": "policy_scope"}]
    else:
        denied = ["core"] if allow_edge else ["core", "edge"]
        assert result["skipped"] == [{"target": target, "reason": "policy_scope"} for target in denied]
        assert [item["target"] for item in result["units"]] == expected
        assert result["issues"] == ([] if allow_edge else ["no_authorized_targets"])


@pytest.mark.parametrize("status", [
    {}, {"aliases": ["edge"]}, {"target_aliases": "edge"}, {"target_aliases": ["edge", ""]},
    {"target_aliases": ["edge", 1]}, {"target_aliases": ["edge"], "aliases": ["core"]},
    *({"target_aliases": ["edge"], "invalid_target_count": value} for value in (None, -1, True, 1.5, "1")),
])
def test_invalid_inventory_stops_before_scope_or_backup(capsys, status):
    def handler(name, args):
        assert name == "helper_status"
        return {"invalid_target_count": 0, **status}

    code, result, calls, backups = run_capture(handler, capsys, kind="config")
    assert code == 1 and result["reason"] == "invalid_response"
    assert len(calls) == 1 and backups == []


@pytest.mark.parametrize("groups", [None, ["west"]])
def test_invalid_targets_leave_membership_unverified(history, capsys, groups):  # noqa: F811
    valid = exos("edge", 10, groups=["west"])
    valid["helper"]["read_inventory"]["config_access"] = ["read", "compare"]
    history.configure(valid, exos("broken", 11, enabled=["unknown_query"]))

    def handler(name, args):
        return backup_reply(args) if name == "config_backup" else structured(history.call(name, args))

    code, result, _, backups = run_capture(handler, capsys, kind="config", inventory_group=groups)
    assert (code, backups) == (2, ["edge"])
    assert result["invalid_target_count"] == 1 and result["issues"] == ["invalid_targets"]


@pytest.mark.parametrize("scope, reason", [
    (None, "target_scope_unavailable"), ({"inventory_groups": "west"}, "invalid_response"),
    ({"ok": False}, "invalid_response"), ({"read_inventory": {"config_access": [False]}}, "invalid_response"),
    ({"target": "core", "inventory_groups": ["west"]}, "invalid_response"),
    ({"target": "core", "read_inventory": {"config_access": ["read", "compare"]}}, "invalid_response"),
    ({"target": "core", "ssh_platform": "exos", "read_inventory": {"config_access": ["other"]}}, "invalid_response"),
])
def test_scope_failure_is_not_a_skip_or_proof_of_unknown_group(capsys, scope, reason):
    def handler(name, args):
        if name == "helper_status":
            return {"target_aliases": ["core", "edge"], "invalid_target_count": 0}
        if name == "target_scope":
            if args["target"] == "core":
                return scope
            return {**args, "ssh_platform": "exos", "inventory_groups": ["east"],
                    "read_inventory": {"config_access": ["read", "compare"]}}
        assert name == "config_backup"
        return backup_reply(args)

    code, result, _, backups = run_capture(handler, capsys, kind="config", inventory_group=["west", "east"])
    assert (code, backups) == (2, ["edge"])
    assert result["units"][0]["reason"] == reason and result["skipped"] == []
    assert result["unmatched_inventory_groups"] == ["west"] and "unknown_inventory_groups" not in result


def test_state_collects_unknown_groups_from_pages_and_continuations(capsys):
    def handler(name, args):
        if "managed_switches" in args:
            return page(device("edge", unit("mac")), unknown_inventory_groups=["c", "a"])
        if "after" not in args:
            return page(device("core", unit("mac")), next_after="core", unknown_inventory_groups=["b"])
        return page(device("edge", unit("mac", "failed", reason="read_limit")), matched=2,
                    pending=[{"target": "edge", "kind": "mac", "reason": "read_limit"}],
                    unknown_inventory_groups=["d", "a"], unverified=1)

    code, result, calls, _ = run_capture(handler, capsys, inventory_group=["all", "a", "b", "c", "d"])
    assert code == 2 and len(calls) == 3
    assert result["unknown_inventory_groups"] == ["a", "b", "c", "d"]
    assert result["issues"] == ["group_unverified", "unknown_inventory_groups"]
    assert all(item["status"] == "ok" for item in result["units"])


@pytest.mark.parametrize("unknown", [None, "west", [1], ["unrequested"]])
def test_state_rejects_invalid_unknown_groups_before_counting_page(capsys, unknown):
    def handler(name, args):
        return page(device("edge", unit("mac")), unknown_inventory_groups=unknown)

    code, result, _, _ = run_capture(handler, capsys, inventory_group=["west"])
    assert code == 1 and result["issues"] == ["invalid_response"] and result["units"] == []
    assert "unrequested" not in json.dumps(result)


def test_empty_state_selection_without_issues_is_incomplete(capsys):
    code, result, calls, _ = run_capture(lambda name, args: page(), capsys)
    assert len(calls) == 1 and result["position"] == {"pages": 1, "next_after": None, "complete": True}
    assert code == 2 and result["issues"] == []


def test_only_config_backup_has_a_maximum_retry_delay():
    schemas = result_schema.published()
    backup = schemas["config_backup"]["properties"]["retry_after_seconds"]
    pending = schemas["history_capture"]["properties"]["pending"]["items"]["properties"]["retry_after_seconds"]
    assert backup["type"] == pending["type"] == "integer"
    assert backup["minimum"] == pending["minimum"] == 0
    assert "maximum" not in pending
    assert backup["maximum"] == 120


def test_config_backups_follow_policy_groups_and_one_busy_retry(capsys):
    busy = {"count": 0}

    def handler(name, args):
        if name == "helper_status":
            return {"target_aliases": ["edge", "core", "lab"], "invalid_target_count": 0}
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
            return {"ok": False, "target": "edge", "platform": "fortios", "status": "failed",
                    "reason": "capture_busy", "retry_after_seconds": 30}
        return {"ok": True, "target": "edge", "platform": "fortios", "status": "ok", "snapshot_id": "cfg_" + "1" * 32}

    calls, factory = gateway(handler)
    slept = []
    code = capture.main(arguments(kind="config", inventory_group=["lab-a"]), factory, slept.append)
    result = json.loads(capsys.readouterr().out)
    backups = [(args["target"], args["platform"], timeout) for name, args, timeout in calls if name == "config_backup"]
    assert backups == [("edge", "fortinet", capture.CONFIG_HTTP_SECONDS)] * 2
    assert slept == [30]
    assert code == 0 and result["status"] == "complete"
    assert [(item["target"], item["status"]) for item in result["units"]] == [("edge", "ok")]
    assert result["skipped"] == [{"target": "core", "reason": "policy_scope"}]


def test_a_refused_call_fails_the_run(capsys):
    calls, factory = gateway(lambda name, args: None)
    assert capture.main(arguments(), factory) == 1
    # A JSON-RPC refusal: the call did not run; nothing is stored, the run starts again next time.
    assert json.loads(capsys.readouterr().out) == {
        "kind": "state", "status": "failed", "units": [], "targets": [], "issues": ["page_refused"],
        "refusal": {"status": "refused", "reason": "invalid_params"},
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
        return page(device("exos", unit("mac"), status="partial", missing=[
            {"kind": "poe", "reason": "source_limit", "required": True},
            {"kind": "nd6", "reason": "unsupported_platform"}]))

    calls, factory = gateway(handler)
    code = capture.main(arguments(kinds=["mac", "poe"]), factory)
    result = json.loads(capsys.readouterr().out)
    assert code == 2 and result["status"] == "incomplete"
    assert {(item.get("kind"), item["status"], item.get("reason")) for item in result["units"]} == {
        ("mac", "ok", None), ("poe", "failed", "source_limit")}


def test_an_unverified_group_selection_is_incomplete(capsys):
    def handler(name, args):
        return page(device("exos", unit("mac")), unverified=1)

    calls, factory = gateway(handler)
    assert capture.main(arguments(inventory_group=["lab-a"]), factory) == 2
    assert json.loads(capsys.readouterr().out)["issues"] == ["group_unverified"]


def test_timeout_units_are_continued_and_captured_units_keep_their_result(capsys):
    def handler(name, args):
        if args.get("kinds") == ["lldp"]:
            return page(device("exos", unit("lldp")))
        return page(device("exos", unit("mac"), unit("lldp", "failed", reason="timeout")),
                    pending=[{"target": "exos", "kind": "lldp", "reason": "timeout"}])

    calls, factory = gateway(handler)
    assert capture.main(arguments(), factory) == 0
    assert [args.get("kinds") for _, args, _ in calls] == [None, ["lldp"]]
    assert calls[1][1]["managed_switches"] == [] and calls[1][1]["targets"] == ["exos"]


def test_continuations_are_bounded_per_run(capsys, monkeypatch):
    monkeypatch.setattr(capture, "MAX_RETRIES", 2)

    def handler(name, args):
        if "managed_switches" in args:
            return page(device("fg", unit("mac", managed_switch=args["managed_switches"][0])))
        return page(device("fg", status="partial"),
                    pending=[{"target": "fg", "kind": "mac", "managed_switch": "S108ENTF0000000%d" % index,
                              "reason": "read_limit"} for index in range(4)])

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
        calls, factory = gateway(lambda name, args: {"target_aliases": [], "invalid_target_count": 0})
        assert capture.main(arguments(kind="config"), factory) == 1
        assert json.loads(capsys.readouterr().out)["issues"] == ["no_authorized_targets"]
    finally:
        os.close(holder)
    capsys.readouterr()
    calls, factory = gateway(lambda name, args: page(device("a", unit("mac"))))
    assert capture.main(arguments(), factory) == 0


@pytest.mark.parametrize("continuation", [False, True], ids=["first-page", "continuation"])
def test_a_failed_target_with_a_stored_unit_is_never_complete(capsys, continuation):
    def handler(name, args):
        if continuation and "managed_switches" not in args:
            return page(device("exos", unit("mac", "failed", reason="read_limit")),
                        pending=[{"target": "exos", "kind": "mac", "reason": "read_limit"}])
        return page(device("exos", unit("mac"), status="failed", reason="internal_error"))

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
        page(device("exos", unit("lldp", "failed", reason="rate_limited")),
             pending=[{"target": "exos", "kind": "lldp", "reason": "rate_limited", "retry_after_seconds": 3}]),
        page(device("exos", unit("lldp"))),
    ])
    waits = []

    def handler(name, args):
        if args.get("kinds") == ["lldp"]:
            return next(answers)
        return page(device("exos", unit("mac"), unit("lldp", "failed", reason="read_limit")),
                    pending=[{"target": "exos", "kind": "lldp", "reason": "read_limit"}])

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
        return page(device("exos", unit("lldp", "failed")),
                    pending=[{"target": "exos", "kind": "lldp", "reason": "rate_limited", "retry_after_seconds": 3}])

    calls, factory = gateway(handler)
    assert capture.main(arguments(), factory, sleep=waits.append) == 1
    assert waits == [3] and len(calls) == 2
    units = json.loads(capsys.readouterr().out)["units"]
    assert [{name: value for name, value in item.items() if name != "snapshot_id"} for item in units] == [
        {"target": "exos", "kind": "lldp", "status": "failed", "reason": "retry_limit", "trend": False}]
