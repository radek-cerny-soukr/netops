"""netops capture: a lost page keeps confirmed work, a reply must match its request, and the exit status says what was
stored (issue #23 R2, R4, R6)."""

import itertools
import json
from types import SimpleNamespace

import httpx
import pytest

from netops import capture

ENDPOINT = "https://netops.example:8443/mcp"
BUSY = {"error": "server_busy", "automatic_retry": True, "operation_may_have_completed": False}
AUDIT_DOWN = {"error": "audit_unavailable", "automatic_retry": False, "operation_may_have_completed": False}
FAILED = {"error": "operation_failed", "automatic_retry": False}
IDS = itertools.count(1)


@pytest.fixture(autouse=True)
def private_lock(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))


def arguments(**values):
    return SimpleNamespace(**{"endpoint": ENDPOINT, "ca": None, "token_file": None, "kind": "state",
                              "target": None, "inventory_group": None, "kinds": None, "lock_file": None, **values})


def sid(prefix="hs_"):
    return prefix + "%032x" % next(IDS)


def unit(kind, status="ok", **extra):
    return {"kind": kind, "status": status, "snapshot_id": sid(), **extra}


def page(*devices, next_after=None, pending=(), **selection):
    return {"status": "complete", "devices": list(devices), "pending": list(pending),
            "selection": {"next_after": next_after, "remaining": 1 if next_after else 0, **selection}}


def device(target, *units, **extra):
    return {"target": target, "status": "complete", "units": list(units), "missing": [], **extra}


class ToolError(Exception):
    """Raised by a handler: the tool answers with isError (structured content may follow stored snapshots)."""


class Outage(Exception):
    """Raised by a handler: the gateway answers with this HTTP status and JSON body (or a transport error)."""

    def __init__(self, status=None, body=None, error=None, headers=None):
        self.status, self.body, self.error, self.headers = status, body, error, headers or {}


def gateway(handler):
    """A JSON MCP endpoint; `handler(name, arguments)` returns structured content or raises Outage."""
    calls = []

    def respond(request):
        incoming = json.loads(request.content)
        if "id" not in incoming:
            return httpx.Response(202)
        if incoming["method"] == "initialize":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"],
                                             "result": {"protocolVersion": capture.PROTOCOL}})
        name, args = incoming["params"]["name"], incoming["params"]["arguments"]
        calls.append((name, args))
        try:
            answer = handler(name, args)
        except ToolError:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"], "result": {
                "content": [{"type": "text", "text": "tool error"}], "isError": True}})
        except Outage as outage:
            if outage.error is not None:
                raise outage.error("connection lost", request=request)
            return httpx.Response(outage.status, json=outage.body, headers=outage.headers)
        # Written with json.dumps as is: a NaN in the answer reaches the client (httpx json= refuses NaN).
        return httpx.Response(200, headers={"Content-Type": "application/json"}, content=json.dumps({
            "jsonrpc": "2.0", "id": incoming["id"], "result": {
                "content": [{"type": "text", "text": "{}"}], "structuredContent": answer, "isError": False}}).encode())

    def factory(args, timeout):
        return httpx.Client(transport=httpx.MockTransport(respond), timeout=timeout)

    return calls, factory


def run(handler, capsys, sleep=None, **values):
    calls, factory = gateway(handler)
    slept = []
    code = capture.main(arguments(**values), factory, sleep or slept.append)
    return code, json.loads(capsys.readouterr().out), calls, slept


def three_pages(failing, outage):
    """Pages a, b, c; the page with index `failing` (0, 1, 2) raises `outage`."""
    answers = {None: page(device("a", unit("mac")), next_after="a"),
               "a": page(device("b", unit("mac")), next_after="b"),
               "b": page(device("c", unit("mac")))}

    def handler(name, args):
        cursor = args.get("after")
        if [None, "a", "b"].index(cursor) == failing:
            raise outage
        return answers[cursor]

    return handler


# ---- R2: a lost page keeps the confirmed units and the last confirmed position --------------------------------


@pytest.mark.parametrize("failing, pages, kept", [(0, 0, 0), (1, 1, 1), (2, 2, 2)], ids=["first", "middle", "last"])
def test_a_page_lost_with_an_unknown_effect_keeps_confirmed_units_and_is_never_repeated(capsys, failing, pages, kept):
    """RED before: HTTP 503 on a later page ended `failed` with `units=[]`."""
    code, result, calls, slept = run(three_pages(failing, Outage(503, FAILED)), capsys)
    assert len(calls) == failing + 1 and slept == []  # no blind repeat, no later page
    assert len(result["units"]) == kept and all(item["status"] == "ok" for item in result["units"])
    assert result["issues"] == ["effect_unknown"]
    assert result["position"] == {"pages": pages, "next_after": [None, "a", "b"][failing], "complete": False}
    assert (code, result["status"]) == ((1, "failed") if kept == 0 else (2, "incomplete"))


def test_a_read_timeout_is_an_unknown_effect(capsys):
    code, result, calls, _ = run(three_pages(2, Outage(error=httpx.ReadTimeout)), capsys)
    assert code == 2 and len(calls) == 3 and result["issues"] == ["effect_unknown"]
    assert result["position"]["next_after"] == "b"


def test_a_page_the_gateway_did_not_run_is_repeated_once_when_it_allows_a_retry(capsys):
    state = {"busy": 1}

    def handler(name, args):
        if args.get("after") == "a" and state["busy"]:
            state["busy"] -= 1
            raise Outage(503, BUSY, headers={"Retry-After": "1"})
        return three_pages(None, None)(name, args)

    code, result, calls, slept = run(handler, capsys)
    assert code == 0 and result["status"] == "complete" and result["issues"] == []
    assert [args.get("after") for _, args in calls] == [None, "a", "a", "b"] and slept == [1]
    assert result["position"] == {"pages": 3, "next_after": None, "complete": True}


def test_a_busy_gateway_asking_for_a_wait_over_the_limit_is_not_repeated_early(capsys):
    """RED before: Retry-After 600 was shortened to a repeat after 1 second (slept == [1], three calls)."""
    code, result, calls, slept = run(three_pages(1, Outage(503, BUSY, headers={"Retry-After": "600"})), capsys)
    assert slept == [] and len(calls) == 2
    assert (code, result["issues"]) == (2, ["page_refused"])
    assert result["position"] == {"pages": 1, "next_after": "a", "complete": False}


@pytest.mark.parametrize("outage", [Outage(503, AUDIT_DOWN), Outage(error=httpx.ConnectError),
                                    Outage(503, BUSY)], ids=["no-automatic-retry", "not-delivered", "busy-twice"])
def test_a_page_known_not_to_have_run_is_refused_without_a_blind_repeat(capsys, outage):
    code, result, calls, slept = run(three_pages(1, outage), capsys)
    assert result["issues"] == ["page_refused"] and code == 2
    # Only the gateway's explicit automatic_retry allows the single repeat.
    assert len(calls) == (3 if outage.body is BUSY else 2)
    assert result["position"] == {"pages": 1, "next_after": "a", "complete": False}


def test_pending_units_of_a_confirmed_page_are_not_continued_after_a_lost_page(capsys):
    def handler(name, args):
        if args.get("after") == "a":
            raise Outage(503, FAILED)
        return page(device("a", unit("mac"), unit("lldp", "failed", reason="read_limit")), next_after="a",
                    pending=[{"target": "a", "kind": "lldp", "reason": "read_limit"}])

    code, result, calls, _ = run(handler, capsys)
    assert code == 2 and len(calls) == 2
    assert {item["kind"]: item.get("reason") for item in result["units"]} == {"mac": None, "lldp": "read_limit"}


def test_a_lost_continuation_ends_the_run_with_the_unit_reason(capsys):
    def handler(name, args):
        if "managed_switches" in args:
            raise Outage(error=httpx.RemoteProtocolError)
        return page(device("a", unit("mac"), unit("lldp", "failed", reason="read_limit"), status="partial"),
                    pending=[{"target": "a", "kind": "lldp", "reason": "read_limit"}])

    code, result, calls, _ = run(handler, capsys)
    assert code == 2 and len(calls) == 2 and result["issues"] == ["effect_unknown"]
    assert next(item for item in result["units"] if item["kind"] == "lldp")["reason"] == "effect_unknown"


# ---- R4: a reply must match its request -----------------------------------------------------------------------


@pytest.mark.parametrize("reply, values", [
    (page(device("other", unit("mac"))), {"target": ["a"]}),                      # unrelated target
    (page(device("a", unit("lldp"))), {"kinds": ["mac"]}),                         # unrelated kind
    (page(device("a", {"status": "ok", "snapshot_id": sid()})), {}),               # unit without a kind
    (page(device("a", unit("mac", snapshot_id="hs_bad"))), {}),                   # not a snapshot ID
    (page(device("a", unit("mac", snapshot_id="hs_" + "f" * 32), unit("lldp", snapshot_id="hs_" + "f" * 32))), {}),
    (page(device("b", unit("mac")), device("a", unit("mac"))), {}),                # out of order
    (page(device("a", unit("mac")), next_after="zz"), {}),                         # cursor not after the page
    ({**page(device("a", unit("mac"))), "selection": {"remaining": 0}}, {}),       # cursor missing
    ({**page(device("a", unit("mac"))), "selection": {"next_after": None, "remaining": 3}}, {}),
    ({**page(device("a", unit("mac"))), "selection": "page 1"}, {}),               # selection as text
    ({k: v for k, v in page(device("a", unit("mac"))).items() if k != "selection"}, {}),
    ({**page(device("a", unit("mac"))), "devices": "a"}, {}),
    (page(device("a", unit("mac")), pending=[{"target": "b", "kind": "mac", "reason": "read_limit"}]), {}),
    (page(device("a", unit("mac", "failed", reason="rate_limited")),
          pending=[{"target": "a", "kind": "mac", "reason": "rate_limited", "retry_after_seconds": -1}]), {}),
    (page(device("a", {"kind": "mac", "status": ["ok"], "snapshot_id": sid()})), {}),  # unit status as a list
    (page(device("a", unit("mac"), status={"state": "complete"})), {}),              # target status as an object
    (page(device("a", unit("mac", "failed", reason="read_limit"), status="partial"),
          pending=[{"target": "a", "kind": "mac", "managed_switch": ["S1"], "reason": "read_limit"}]), {}),
    (page(device("a", unit("mac"), status="partial",
                 missing=[{"kind": "lldp", "required": True, "managed_switch": ["S1"], "reason": "read_limit"}])), {}),
    (page(device("a", unit("mac"), status="partial",
                 missing=[{"kind": "lldp", "required": True, "reason": float("nan")}])), {}),
    (page(device("a", unit("mac", "failed", reason="read_limit"), status="partial"),
          pending=[{"target": "a", "kind": "mac", "reason": float("nan")}]), {}),
    (page(device("a", status="failed", reason=float("nan"))), {}),
], ids=["target", "kind", "no-kind", "snapshot-format", "snapshot-repeated", "order", "cursor", "no-cursor",
        "cursor-remaining", "selection-text", "no-selection", "devices-text", "pending-target", "negative-wait",
        "unit-status-list", "target-status-object", "pending-switch-list", "missing-switch-list",
        "missing-reason-nan", "pending-reason-nan", "target-reason-nan"])
def test_a_reply_that_does_not_match_its_request_counts_nothing(capsys, reply, values):
    """RED before: such replies ended complete with code 0, or raised AttributeError (selection as text),
    TypeError (a status, or a managed switch of a missing or pending unit, as a list or object) or ValueError when
    the JSON output was written (a NaN reason); each was a traceback without JSON output."""
    code, result, calls, slept = run(lambda name, args: reply, capsys, **values)
    assert (code, result["status"], result["units"], result["issues"]) == (1, "failed", [], ["invalid_response"])
    assert len(calls) == 1 and slept == []


@pytest.mark.parametrize("first, values", [
    (device("a", unit("mac")), {"kinds": ["mac", "lldp"]}),
    (device("a", unit("mac")), {"kinds": ["mac", "lldp"], "target": ["a"]}),
    (device("a", unit("mac"), missing=[{"kind": "lldp", "reason": "policy_scope"}]), {"kinds": ["mac", "lldp"]}),
    (device("a", unit("mac")), {"kinds": ["default", "lag"]}),
    (device("a", unit("mac", "failed", reason="device_cli_error"), unit("mac")), {}),
    (device("a", unit("mac"), unit("mac", "failed", reason="device_cli_error")), {}),
    (device("a", unit("mac"), unit("mac")), {}),
    (device("a", unit("mac", "failed", managed_switch="S108ENTF00000001", reason="device_cli_error"),
            unit("mac", managed_switch="S108ENTF00000001")), {}),
], ids=["kind", "kind-of-a-target", "kind-not-required", "kind-besides-default", "failed-then-ok", "ok-then-failed",
        "ok-twice", "switch-failed-then-ok"])
def test_an_unreported_kind_or_a_unit_listed_twice_is_an_invalid_reply(capsys, first, values):
    """RED before: complete with code 0 (ok-then-failed: failed with code 1 and no issue)."""
    code, result, calls, slept = run(lambda name, args: page(first), capsys, **values)
    assert (code, result["status"], result["units"], result["issues"]) == (1, "failed", [], ["invalid_response"])
    assert len(calls) == 1 and slept == []


@pytest.mark.parametrize("second", [
    device("b", unit("mac")), device("b", unit("mac", "failed", reason="unparsed"), unit("mac"), unit("lldp")),
], ids=["kind", "unit-twice"])
def test_an_incomplete_later_page_keeps_the_units_of_the_first_page(capsys, second):
    """RED before: complete with code 0."""
    answers = {None: page(device("a", unit("mac"), unit("lldp")), next_after="a"), "a": page(second)}
    code, result, calls, _ = run(lambda name, args: answers[args.get("after")], capsys, kinds=["mac", "lldp"])
    assert (code, result["status"], result["issues"]) == (2, "incomplete", ["invalid_response"]) and len(calls) == 2
    assert [(item["target"], item["kind"], item["status"]) for item in result["units"]] == [
        ("a", "mac", "ok"), ("a", "lldp", "ok")]
    assert result["position"] == {"pages": 1, "next_after": "a", "complete": False}


def test_a_failed_target_need_not_list_the_named_kinds(capsys):
    reply = page(device("a", status="failed", reason="auth_failed"), device("b", unit("mac"), unit("lldp")))
    code, result, _, _ = run(lambda name, args: {**reply, "status": "partial"}, capsys, kinds=["mac", "lldp"])
    assert (code, result["status"], result["issues"]) == (2, "incomplete", [])
    assert result["targets"] == [{"target": "a", "status": "failed", "reason": "auth_failed"}]
    assert [item["target"] for item in result["units"]] == ["b", "b"]


@pytest.mark.parametrize("wait, slept, code", [(120, [120], 0), (121, [], 1)], ids=["at-the-limit", "over-the-limit"])
def test_a_rate_limited_unit_waits_at_most_120_seconds(capsys, wait, slept, code):
    def handler(name, args):
        if "managed_switches" in args:
            return page(device("a", unit("mac")))
        return page(device("a", unit("mac", "failed", reason="rate_limited"), status="partial"),
                    pending=[{"target": "a", "kind": "mac", "reason": "rate_limited", "retry_after_seconds": wait}])

    rc, result, calls, waits = run(handler, capsys)
    assert (rc, waits, len(calls)) == (code, slept, 1 + len(slept))
    assert result["units"][0]["status"] == ("ok" if code == 0 else "failed")


def test_a_repeated_target_on_the_next_page_ends_the_run_with_the_first_page_kept(capsys):
    def handler(name, args):
        return page(device("a", unit("mac")), next_after="a")

    code, result, calls, _ = run(handler, capsys)
    assert code == 2 and len(calls) == 2 and result["issues"] == ["invalid_response"]
    assert len(result["units"]) == 1 and result["position"] == {"pages": 1, "next_after": "a", "complete": False}


def test_an_explicit_target_missing_from_every_page_is_not_complete(capsys):
    code, result, _, _ = run(lambda name, args: page(device("a", unit("mac"))), capsys, target=["a", "b"])
    assert code == 2 and result["targets"] == [{"target": "b", "status": "failed", "reason": "target_missing"}]


def test_a_continuation_must_answer_its_own_unit(capsys):
    def handler(name, args):
        if "managed_switches" in args:
            return page(device("fg", unit("mac", managed_switch="S108ENTF00000002")))
        return page(device("fg", unit("mac", "failed", managed_switch="S108ENTF00000001", reason="read_limit"),
                           status="partial"),
                    pending=[{"target": "fg", "kind": "mac", "managed_switch": "S108ENTF00000001",
                              "reason": "read_limit"}])

    code, result, calls, _ = run(handler, capsys)
    assert code == 1 and len(calls) == 2 and result["issues"] == ["invalid_response"]
    assert [(item.get("managed_switch"), item["reason"]) for item in result["units"]] == [
        ("S108ENTF00000001", "invalid_response")]


@pytest.mark.parametrize("reply", [{**page(device("a", unit("mac"))), "ok": False},
                                   {**page(device("a", unit("mac"))), "status": "failed"}], ids=["ok-false", "failed"])
def test_a_page_reported_as_failed_is_never_complete(capsys, reply):
    """RED before: ok=false with stored units ended complete with code 0."""
    code, result, _, _ = run(lambda name, args: reply, capsys)
    assert (code, result["status"], result["units"], result["issues"]) == (1, "failed", [], ["page_refused"])


def test_a_page_whose_every_target_failed_lists_them_and_the_run_continues(capsys):
    """Helper contract (history_capture): a call that ran answers status complete or partial, never failed or ok;
    a page whose every device failed is partial with failed devices. They are failed targets, the next page follows."""
    answers = {None: {**page(device("a", status="failed", reason="auth_failed"), device("b", status="failed"),
                             next_after="b"), "status": "partial"},
               "b": page(device("c", unit("mac")))}
    code, result, calls, _ = run(lambda name, args: answers[args.get("after")], capsys)
    assert (code, result["status"], result["issues"]) == (2, "incomplete", []) and len(calls) == 2
    assert result["targets"] == [{"target": "a", "status": "failed", "reason": "auth_failed"},
                                 {"target": "b", "status": "failed", "reason": "no_units"}]
    assert [item["target"] for item in result["units"]] == ["c"]
    assert result["position"] == {"pages": 2, "next_after": None, "complete": True}


def test_a_stored_status_without_a_snapshot_id_is_an_unconfirmed_write(capsys):
    reply = page(device("a", {"kind": "mac", "status": "ok"}))
    code, result, _, _ = run(lambda name, args: reply, capsys)
    assert code == 1 and result["units"] == [{"target": "a", "kind": "mac", "status": "failed",
                                              "reason": "unconfirmed_write", "trend": False}]


def config_handler(backup, scope=None):
    def handler(name, args):
        if name == "target_scope":
            return scope or {"target": "edge", "ssh_platform": "fortinet",
                             "read_inventory": {"config_access": ["read", "compare"]}}
        return backup(args)
    return handler


@pytest.mark.parametrize("reply, reason", [
    ({"ok": True, "target": "other", "status": "complete", "snapshot_id": sid("cfg_")}, "invalid_response"),
    ({"ok": True, "status": "complete", "snapshot_id": sid("cfg_")}, "invalid_response"),
    ({"ok": False, "target": "edge", "status": "complete", "snapshot_id": sid("cfg_")}, "invalid_response"),
    ({"ok": False, "target": "edge", "status": "complete"}, "invalid_response"),
    ({"ok": True, "target": "edge", "status": "complete"}, "unconfirmed_write"),
    ({"ok": True, "target": "edge", "status": "complete", "snapshot_id": "cfg_example"}, "unconfirmed_write"),
    ({"ok": False, "target": "edge", "status": "failed", "error_code": "capture_busy", "retry_after_seconds": -1},
     "invalid_response"),
    ({"ok": False, "target": "edge", "status": "failed", "error_code": "capture_busy", "retry_after_seconds": "30"},
     "invalid_response"),
], ids=["other-target", "no-target", "ok-false", "ok-false-no-snapshot", "no-snapshot", "bad-snapshot", "negative-wait", "text-wait"])
def test_a_configuration_backup_must_confirm_its_target_and_write(capsys, reply, reason):
    """RED before: these replies counted as stored (code 0), or slept for -1 seconds (ValueError, units lost)."""
    code, result, calls, slept = run(config_handler(lambda args: reply), capsys, kind="config", target=["edge"])
    assert (code, result["units"]) == (1, [{"target": "edge", "kind": "config", "status": "failed", "reason": reason}])
    assert slept == [] and len(calls) == 2


def test_a_busy_backup_reported_by_the_helper_is_retried_once(capsys):
    """RED before: the Helper names capture_busy in error_code, the client looked at reason only."""
    answers = iter([{"ok": False, "target": "edge", "status": "failed", "error_code": "capture_busy",
                     "retry_after_seconds": 30},
                    {"ok": True, "target": "edge", "status": "complete", "snapshot_id": sid("cfg_")}])
    code, result, calls, slept = run(config_handler(lambda args: next(answers)), capsys, kind="config",
                                     target=["edge"])
    assert code == 0 and slept == [30] and [name for name, _ in calls] == ["target_scope", "config_backup",
                                                                          "config_backup"]


def test_a_text_selection_in_target_scope_is_a_controlled_failure(capsys):
    scope = {"target": "edge", "ssh_platform": "fortinet", "inventory_groups": "lab",
             "read_inventory": "read,compare"}
    code, result, _, _ = run(config_handler(lambda args: pytest.fail("no backup"), scope), capsys, kind="config",
                             inventory_group=["lab"], target=["edge"])
    assert code == 1 and result["units"][0]["reason"] == "invalid_response"


@pytest.mark.parametrize("scope, groups, reason", [
    ({"inventory_groups": None}, ["lab"], None),
    ({"read_inventory": None}, None, "policy_scope"),
    ({"read_inventory": {"config_access": None}}, None, "policy_scope"),
    ({"inventory_groups": [["lab"]]}, ["lab"], "invalid_response"),
], ids=["groups-null", "inventory-null", "access-null", "group-not-text"])
def test_null_in_target_scope_means_empty(capsys, scope, groups, reason):
    """RED before: null was invalid_response before the group filter; a group that is not text raised TypeError."""
    scope = {"target": "edge", "ssh_platform": "fortinet", "inventory_groups": ["other"],
             "read_inventory": {"config_access": ["read", "compare"]}, **scope}
    code, result, calls, _ = run(config_handler(lambda args: pytest.fail("no backup"), scope), capsys, kind="config",
                                 inventory_group=groups, target=["edge"])
    expected = [] if reason is None else [{"target": "edge", "kind": "config", "status": "failed", "reason": reason}]
    assert (code, result["units"], len(calls)) == ((2, [], 1) if reason is None else (1, expected, 1))


@pytest.mark.parametrize("failure, reason", [
    (Outage(503, AUDIT_DOWN), "page_refused"), (Outage(503, FAILED), "effect_unknown"),
    (ToolError(), "effect_unknown"), ({"ok": False, "target": "edge", "status": "complete"}, "invalid_response"),
], ids=["not-run", "unknown", "tool-error", "invalid"])
def test_a_failed_backup_call_names_what_is_known_about_its_effect(capsys, failure, reason):
    """1.0.24 named every failed config_backup call gateway_unavailable."""
    def backup(args):
        if isinstance(failure, Exception):
            raise failure
        return failure

    code, result, calls, _ = run(config_handler(backup), capsys, kind="config", target=["edge"])
    assert (code, result["units"]) == (1, [{"target": "edge", "kind": "config", "status": "failed", "reason": reason}])
    assert "reason" not in result and len(calls) == 2


# ---- R6: what the exit status says -----------------------------------------------------------------------------


@pytest.mark.parametrize("units, code, status", [
    ([unit("mac", "partial", reason="unparsed")], 2, "incomplete"),
    ([{"kind": "mac", "status": "partial", "reason": "unparsed"}], 1, "failed"),
    ([unit("mac", "partial", reason="unparsed"), unit("lldp")], 2, "incomplete"),
    ([unit("mac", "failed", reason="device_cli_error")], 1, "failed"),
    ([unit("mac", "failed", reason="device_cli_error"), unit("lldp")], 2, "incomplete"),
    ([unit("mac", "empty"), unit("lldp")], 0, "complete"),
], ids=["partial-with-id", "partial-without-id", "partial-and-ok", "failed-attempt", "failed-and-ok", "complete"])
def test_the_exit_status_counts_stored_data_and_trend_marks_complete_snapshots(capsys, units, code, status):
    """RED before: a single partial unit with a snapshot ID ended failed (1), with another unit incomplete (2)."""
    reply = page(device("a", *units, status="complete" if code == 0 else "partial"))
    rc, result, _, _ = run(lambda name, args: reply, capsys)
    assert (rc, result["status"]) == (code, status)
    assert [item["trend"] for item in result["units"]] == [
        item["status"] in ("ok", "empty") and "snapshot_id" in item for item in units]


def test_a_partial_target_is_listed_apart_from_its_units(capsys):
    reply = page(device("a", unit("mac"), status="partial", reason="internal_error"))
    code, result, _, _ = run(lambda name, args: reply, capsys)
    assert code == 2 and result["units"][0]["status"] == "ok" and result["units"][0]["trend"] is True
    assert result["targets"] == [{"target": "a", "status": "partial", "reason": "internal_error"}]
