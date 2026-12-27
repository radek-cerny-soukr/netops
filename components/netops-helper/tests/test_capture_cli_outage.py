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
    return {"kind": kind, "status": status, "snapshot_id": sid(), "reads": [],
            "row_count": 1 if status == "ok" else 0, "truncated": False, **extra}


def page(*devices, next_after=None, pending=(), **selection):
    remaining = selection.get("remaining", 1 if next_after else 0)
    counts = {"matched": len(devices) + remaining, "returned": len(devices), "remaining": remaining,
              "unverified": 0, "next_after": next_after, **selection}
    partial = remaining or counts["unverified"] or pending or any(d["status"] != "complete" for d in devices)
    return {"status": "partial" if partial else "complete", "devices": list(devices), "pending": list(pending),
            "selection": counts}


def device(target, *units, **extra):
    status = "partial" if any(u["status"] not in ("ok", "empty") for u in units) else "complete"
    return {"target": target, "platform": "exos", "status": status, "units": list(units), "missing": [], **extra}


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
    answers = {None: page(device("a", unit("mac")), next_after="a", remaining=2),
               "a": page(device("b", unit("mac")), next_after="b", matched=3),
               "b": page(device("c", unit("mac")), matched=3)}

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
    answers = {None: page(device("a", unit("mac"), unit("lldp")), next_after="a"), "a": page(second, matched=2)}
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
    """A failed page listing stored units cannot prove that the call did not start."""
    code, result, _, _ = run(lambda name, args: reply, capsys)
    assert (code, result["status"], result["units"], result["issues"]) == (1, "failed", [], ["effect_unknown"])
    assert "refusal" not in result


def test_a_page_whose_every_target_failed_lists_them_and_the_run_continues(capsys):
    """Helper contract (history_capture): a call that ran answers status complete or partial, never failed or ok;
    a page whose every device failed is partial with failed devices. They are failed targets, the next page follows."""
    answers = {None: {**page(device("a", status="failed", reason="auth_failed"), device("b", status="failed"),
                             next_after="b"), "status": "partial"},
               "b": page(device("c", unit("mac")), matched=3)}
    code, result, calls, _ = run(lambda name, args: answers[args.get("after")], capsys)
    assert (code, result["status"], result["issues"]) == (2, "incomplete", []) and len(calls) == 2
    assert result["targets"] == [{"target": "a", "status": "failed", "reason": "auth_failed"},
                                 {"target": "b", "status": "failed", "reason": "no_units"}]
    assert [item["target"] for item in result["units"]] == ["c"]
    assert result["position"] == {"pages": 2, "next_after": None, "complete": True}


def test_a_stored_status_without_a_snapshot_id_is_an_unconfirmed_write(capsys):
    sample = unit("mac")
    del sample["snapshot_id"]
    reply = page(device("a", sample))
    code, result, _, _ = run(lambda name, args: reply, capsys)
    assert code == 1 and result["units"] == [{"target": "a", "kind": "mac", "status": "failed",
                                              "reason": "unconfirmed_write", "trend": False}]


def config_handler(backup, scope=None):
    def handler(name, args):
        if name == "target_scope":
            return scope or {**args, "ssh_platform": "fortinet",
                             "read_inventory": {"config_access": ["read", "compare"]}}
        return backup(args)
    return handler


def stored_backup(**fields):
    return {"ok": True, "target": "edge", "platform": "fortios", "status": "complete",
            "snapshot_id": sid("cfg_"), **fields}


def busy_backup(field="error_code", **fields):
    return {"ok": False, "target": "edge", "platform": "fortios", "status": "failed",
            field: "capture_busy", **fields}


@pytest.mark.parametrize("status, extra, expected, rc", [
    ("complete", {"history_retained": True, "bytes": 42}, "ok", 0),
    ("complete", {}, "ok", 0),
    ("incomplete", {"reason": "configuration_visibility_incomplete"}, "incomplete", 2),
])
def test_config_backup_accepts_standard_and_strict_receipts(capsys, status, extra, expected, rc):
    reply = stored_backup(status=status, **extra)
    code, result, calls, slept = run(config_handler(lambda args: reply), capsys, kind="config", target=["edge"])
    assert calls[-1] == ("config_backup", {"target": "edge", "platform": "fortinet"})
    assert code == rc and not slept
    assert result["units"] == [{"target": "edge", "kind": "config", "status": expected,
                                "snapshot_id": reply["snapshot_id"],
                                **({"reason": extra["reason"]} if "reason" in extra else {})}]


@pytest.mark.parametrize("missing", ["target", "platform", "ok", "snapshot_id"])
def test_config_backup_requires_receipt_fields(capsys, missing):
    reply = stored_backup()
    del reply[missing]
    code, result, calls, slept = run(config_handler(lambda args: reply), capsys, kind="config", target=["edge"])
    assert (code, len(calls), slept) == (1, 2, [])
    assert result["units"][0]["reason"] == ("unconfirmed_write" if missing == "snapshot_id" else "invalid_response")


@pytest.mark.parametrize("reply, reason, keep_id", [
    (stored_backup(target="other"), "invalid_response", False),
    (stored_backup(platform="fortiadc"), "invalid_response", False),
    (stored_backup(ok=False), "invalid_response", True),
    (stored_backup(ok=1), "invalid_response", True),
    (stored_backup(history_retained=False), "invalid_response", True),
    (stored_backup(history_retained=1), "invalid_response", True),
    (stored_backup(error_code="capture_busy"), "invalid_response", True),
    (stored_backup(reason="capture_busy"), "invalid_response", True),
    (stored_backup(snapshot_id="cfg_example"), "unconfirmed_write", False),
    (stored_backup(snapshot_id=None), "unconfirmed_write", False),
    ({"target": "edge", "platform": "fortios", "ok": False, "status": "complete"}, "invalid_response", False),
    ({"target": "edge", "platform": "fortios", "status": "failed", "error_code": "capture_busy"},
     "invalid_response", False),
    (busy_backup(target="other"), "invalid_response", False),
    (busy_backup(platform="exos"), "invalid_response", False),
    (busy_backup(ok=True), "invalid_response", False),
    (busy_backup(ok=0), "invalid_response", False),
    (busy_backup(history_retained=True), "invalid_response", False),
    (busy_backup(history_retained=0), "invalid_response", False),
    (busy_backup(reason="history_capacity"), "invalid_response", False),
    (busy_backup("reason", error_code="history_capacity"), "invalid_response", False),
    (busy_backup(snapshot_id=None), "invalid_response", False),
    (busy_backup(captured_at="2026-01-01T00:00:00Z"), "invalid_response", False),
    (busy_backup(bytes=0), "invalid_response", False),
    (busy_backup(retention={}), "invalid_response", False),
    (busy_backup(identical_to=sid("cfg_")), "invalid_response", False),
    (busy_backup(error_code="history_capacity", snapshot_id=sid("cfg_")), "invalid_response", True),
    (busy_backup(error_code="history_capacity", history_retained=False), "effect_unknown", False),
])
def test_a_configuration_backup_must_confirm_its_target_and_write(capsys, reply, reason, keep_id):
    code, result, calls, slept = run(config_handler(lambda args: reply), capsys, kind="config", target=["edge"])
    assert (len(calls), slept) == (2, [])
    expected = {"target": "edge", "kind": "config", "status": "failed", "reason": reason}
    if keep_id:
        expected["snapshot_id"] = reply["snapshot_id"]
    assert (code, result["units"]) == (1, [expected])


@pytest.mark.parametrize("field", ["error_code", "reason"])
@pytest.mark.parametrize("reuse", [False, True])
def test_busy_with_an_id_is_not_retried_or_counted_on_another_target(capsys, field, reuse):
    identity = sid("cfg_")
    other = identity if reuse else sid("cfg_")

    def backup(args):
        if args["target"] == "core":
            return busy_backup(field, target="core", snapshot_id=identity, history_retained=False)
        return stored_backup(snapshot_id=other)

    code, result, calls, slept = run(config_handler(backup), capsys, kind="config", target=["core", "edge"])
    assert [args["target"] for name, args in calls if name == "config_backup"] == ["core", "edge"]
    assert slept == [] and code == (1 if reuse else 2)
    first, second = result["units"]
    assert first == {"target": "core", "kind": "config", "status": "failed", "reason": "invalid_response",
                     "snapshot_id": identity}
    assert second["target"] == "edge"
    if reuse:
        assert (second["status"], second["reason"]) == ("failed", "unconfirmed_write")
    else:
        assert (second["status"], second["snapshot_id"]) == ("ok", other)


@pytest.mark.parametrize("first, rc, statuses", [
    ({}, 2, ["ok", "failed"]),
    ({"history_retained": False}, 1, ["failed", "failed"]),
    ({"platform": "exos"}, 2, ["failed", "ok"]),
    ({"target": "other"}, 2, ["failed", "ok"]),
])
def test_backup_id_is_reserved_only_for_a_matching_receipt(capsys, first, rc, statuses):
    reply = stored_backup()
    answers = iter([{**reply, "target": "core", **first}, reply])
    code, result, calls, slept = run(config_handler(lambda args: next(answers)), capsys, kind="config",
                                     target=["core", "edge"])
    assert (code, len(calls), slept) == (rc, 4, [])
    assert [unit["status"] for unit in result["units"]] == statuses
    if statuses[1] == "failed":
        assert result["units"][1]["reason"] == "unconfirmed_write"


@pytest.mark.parametrize("field", ["error_code", "reason"])
@pytest.mark.parametrize("delay, expected", [
    ({}, 30), ({"retry_after_seconds": 0}, 0), ({"retry_after_seconds": 30}, 30), ({"retry_after_seconds": 120}, 120),
])
def test_a_busy_backup_reported_by_the_helper_is_retried_once(capsys, field, delay, expected):
    answers = iter([busy_backup(field, **delay), stored_backup()])
    waits, times = [], []

    def backup(args):
        times.append(sum(waits))
        return next(answers)

    code, result, calls, _ = run(config_handler(backup), capsys, sleep=waits.append, kind="config", target=["edge"])
    assert code == 0 and result["status"] == "complete"
    assert waits == [expected] and times == [0, expected]
    assert [name for name, _ in calls] == ["target_scope", "config_backup", "config_backup"]


@pytest.mark.parametrize("wait", [-1, 121, 600, "30", None, True, False, 30.0])
def test_invalid_backup_delay_never_sleeps_or_retries(capsys, wait):
    reply = busy_backup(retry_after_seconds=wait)
    code, result, calls, slept = run(config_handler(lambda args: reply), capsys, kind="config", target=["edge"])
    assert (len(calls), slept) == (2, [])
    assert (code, result["units"][0]["reason"]) == (1, "invalid_response")


@pytest.mark.parametrize("second, reason", [
    (busy_backup(retry_after_seconds=120), "capture_busy"),
    (busy_backup(retry_after_seconds=121), "invalid_response"),
    (busy_backup(retry_after_seconds=None), "invalid_response"),
    (busy_backup(snapshot_id=sid("cfg_")), "invalid_response"),
    (stored_backup(platform="exos"), "invalid_response"),
])
def test_backup_retry_checks_the_second_receipt_without_a_third_call(capsys, second, reason):
    answers = iter([busy_backup(reason="capture_busy", history_retained=False), second])
    code, result, calls, slept = run(config_handler(lambda args: next(answers)), capsys, kind="config", target=["edge"])
    assert (code, len(calls), slept, result["units"][0]["reason"]) == (1, 3, [30], reason)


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
    assert (code, result["units"], len(calls)) == (2 if reason == "policy_scope" else 1, expected, 1)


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
    expected = {"target": "edge", "kind": "config", "status": "failed", "reason": reason}
    if reason == "page_refused":
        expected["refusal"] = {"status": "refused", "reason": "audit_unavailable"}
    assert (code, result["units"]) == (1, [expected])
    assert "reason" not in result and len(calls) == 2


# ---- R6: what the exit status says -----------------------------------------------------------------------------


@pytest.mark.parametrize("units, code, status", [
    ([unit("mac", "partial", reason="unparsed")], 2, "incomplete"),
    ([unit("mac", "partial", reason="unparsed", snapshot_id=None)], 1, "failed"),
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
        item["status"] in ("ok", "empty") and bool(item.get("snapshot_id")) for item in units]


def test_a_partial_target_is_listed_apart_from_its_units(capsys):
    reply = page(device("a", unit("mac"), status="partial", reason="internal_error"))
    code, result, _, _ = run(lambda name, args: reply, capsys)
    assert code == 2 and result["units"][0]["status"] == "ok" and result["units"][0]["trend"] is True
    assert result["targets"] == [{"target": "a", "status": "partial", "reason": "internal_error"}]


@pytest.mark.parametrize("status", ["ok", "empty", "partial"])
@pytest.mark.parametrize("confirmed", [True, False])
@pytest.mark.parametrize("cut", [False, True])
def test_sample_evidence(capsys, status, confirmed, cut):
    identity = sid() if confirmed else None
    reply = page(device("a", unit("mac", status, truncated=cut, snapshot_id=identity)))
    code, result, calls, _ = run(lambda *_: reply, capsys)
    assert len(calls) == 1 and not result["issues"]
    entry, = result["units"]
    assert entry.get("snapshot_id") == identity
    assert entry["trend"] is (confirmed and not cut and status != "partial")
    if not confirmed:
        assert (code, result["status"], entry["status"], entry["reason"]) == (
            1, "failed", "failed", "unconfirmed_write")
    elif cut:
        assert (code, result["status"], entry["status"], entry["reason"]) == (
            2, "incomplete", "partial", "truncated")
    else:
        assert entry["status"] == status
        assert (code, result["status"]) == ((2, "incomplete") if status == "partial" else (0, "complete"))


@pytest.mark.parametrize("reason", ["unparsed", "incomplete", "unmeasured_key", "redacted_key"])
def test_truncated_sample_keeps_the_helper_reason(capsys, reason):
    sample = unit("mac", "partial", truncated=True, reason=reason)
    code, result, _, _ = run(lambda *_: page(device("a", sample)), capsys)
    assert (code, result["status"], result["issues"]) == (2, "incomplete", [])
    assert result["units"] == [{"target": "a", "kind": "mac", "snapshot_id": sample["snapshot_id"],
                                "status": "partial", "reason": "truncated", "helper_reason": reason, "trend": False}]


def assert_rejected(capsys, reply):
    code, result, calls, sleeps = run(lambda *_: reply, capsys)
    assert (code, result["status"], result["issues"]) == (1, "failed", ["invalid_response"])
    assert result["units"] == result["targets"] == sleeps == []
    assert len(calls) == 1 and result["position"] == {"pages": 0, "next_after": None, "complete": False}


@pytest.mark.parametrize("field", ["row_count", "matched", "returned", "remaining", "unverified", "truncated"])
@pytest.mark.parametrize("bad", ["absent", None, -1, 1.0, "1", "wrong_type"])
def test_receipt_requires_typed_counts_and_truncation(capsys, field, bad):
    sample = unit("mac")
    reply = page(device("a", sample))
    record = sample if field in sample else reply["selection"]
    if bad == "absent":
        del record[field]
    elif bad == "wrong_type":
        record[field] = 0 if field == "truncated" else bool(record[field])
    else:
        record[field] = bad
    assert_rejected(capsys, reply)


@pytest.mark.parametrize("field", ["status", "devices", "pending", "device_status", "units", "missing", "next_after"])
def test_missing_page_fields(capsys, field):
    target = device("a", unit("mac"))
    reply = page(target)
    if field == "next_after":
        del reply["selection"][field]
    elif field == "device_status":
        del target["status"]
    elif field in ("units", "missing"):
        del target[field]
    else:
        del reply[field]
    assert_rejected(capsys, reply)


@pytest.mark.parametrize("reply", [
    page(device("a")),
    page(device("a", unit("mac"), reason="internal_error")),
    page(device("a", unit("mac"), missing=[{"kind": "poe", "required": 1}])),
    page(device("a", unit("mac", "empty", row_count=1))),
    page(device("a", unit("mac")), matched=2),
    page(device("a", unit("mac")), returned=2, matched=2),
    page(device("a", unit("mac")), next_after="a", remaining=0),
    page(device("a", unit("mac")), remaining=1),
    page(next_after="a", remaining=1),
    {**page(device("a", unit("mac"))), "status": "partial"},
    {**page(device("a", unit("mac")), unverified=1), "status": "complete"},
    {**page(device("a", unit("mac")), next_after="a"), "status": "complete"},
    {**page(device("a", status="failed")), "status": "complete"},
    page(device("a", unit("mac", "failed"), status="complete")),
    page(device("a", unit("mac", "partial"), status="complete")),
    page(device("a", unit("mac"), missing=[{"kind": "lldp", "required": True, "reason": "source_limit"}])),
    page(device("a", unit("mac")), pending=[{"target": "a", "kind": "lldp", "reason": "timeout"}]),
    page(device("a", unit("mac"), status="partial"), pending=[{"target": "a", "kind": "mac", "reason": "timeout"}]),
], ids=["empty-device", "device-error", "required-type", "empty-rows", "hidden-tail", "device-count",
        "extra-cursor", "lost-cursor", "no-progress", "unexplained-partial", "unverified", "remaining",
        "failed-target", "failed-unit", "partial-unit", "required", "pending", "stored-and-pending"])
def test_contradictory_receipt(capsys, reply):
    assert_rejected(capsys, reply)


@pytest.mark.parametrize("before, after, expected", [
    ("bcd", "bc", "bc"),
    ("bc", "b", "b"),
    ("bc", "bcdef", "bcdef"),
    ("bcd", "cd", "bcd"),
    ("bcd", "abc", "bc"),
], ids=["removed", "empty-tail", "growing", "removed-before-cursor", "moved-across-cursor"])
def test_changed_selection_follows_the_cursor_to_the_end(capsys, before, after, expected):
    def handler(name, args):
        cursor = args.get("after", "")
        inventory = after if cursor else before
        tail = [alias for alias in inventory if alias > cursor]
        if not tail:
            return page(matched=len(inventory))
        return page(device(tail[0], unit("mac")), matched=len(inventory), remaining=len(tail) - 1,
                    next_after=tail[0] if len(tail) > 1 else None)

    code, result, calls, _ = run(handler, capsys, inventory_group=["west"])
    assert (code, result["status"], result["issues"]) == (2, "incomplete", ["selection_changed"])
    assert [entry["target"] for entry in result["units"]] == list(expected)
    assert all(entry["trend"] for entry in result["units"])
    cursors = expected[:-1] if len(expected) > 1 else expected  # The last page can be empty.
    assert [args.get("after") for _, args in calls] == [None, *cursors]
    assert result["position"] == {"pages": len(calls), "next_after": None, "complete": True}


@pytest.mark.parametrize("change", ["short-total", "cycle", "cursor", "duplicate-id", "returned", "status"])
def test_bad_second_page_keeps_only_confirmed_work(capsys, change):
    stored = unit("mac")
    first = page(device("a", stored), next_after="a", remaining=2)
    second = page(device("b", unit("mac")), matched=3, next_after="b")
    if change == "short-total":
        second["selection"]["matched"] = 1
    elif change == "cycle":
        second["devices"][0]["target"] = second["selection"]["next_after"] = "a"
    elif change == "cursor":
        second["selection"]["next_after"] = "a"
    elif change == "duplicate-id":
        second["devices"][0]["units"][0]["snapshot_id"] = stored["snapshot_id"]
    elif change == "returned":
        second["selection"]["returned"] = 2
    else:
        second["status"] = "complete"
    code, result, calls, _ = run(lambda _, args: second if "after" in args else first, capsys)
    assert (code, result["status"], result["issues"]) == (2, "incomplete", ["invalid_response"])
    assert len(calls) == 2 and result["position"] == {"pages": 1, "next_after": "a", "complete": False}
    assert [entry["snapshot_id"] for entry in result["units"]] == [stored["snapshot_id"]]


@pytest.mark.parametrize("reason", [None, "internal_error"])
@pytest.mark.parametrize("attempt", ["pending-only", "with-other", "with-failed"])
def test_continuation_resolves_only_the_pending_work(capsys, reason, attempt):
    pending = {"target": "a", "kind": "mac", "managed_switch": "S108ENTF00000001", "reason": "timeout"}
    other = [unit("lldp")] if attempt == "with-other" else []
    listed = [unit("mac", "failed", managed_switch=pending["managed_switch"])] if attempt == "with-failed" else other
    first = page(device("a", *listed, status="partial", **({"reason": reason} if reason else {})), pending=[pending])
    receipt = unit("mac", managed_switch=pending["managed_switch"])
    answers = iter([first, page(device("a", receipt))])
    code, result, calls, _ = run(lambda *_: next(answers), capsys)
    assert calls[1][1] == {"targets": ["a"], "kinds": ["mac"], "managed_switches": [pending["managed_switch"]],
                           "timeout_seconds": capture.STATE_TIMEOUT_SECONDS}
    assert (code, result["status"]) == ((2, "incomplete") if reason else (0, "complete"))
    assert [item["reason"] for item in result["targets"]] == ([reason] if reason else [])
    assert [item["snapshot_id"] for item in result["units"]] == [item["snapshot_id"] for item in [*other, receipt]]
    assert all(item["trend"] for item in result["units"])


def test_empty_continuation_keeps_the_failure_and_continues_the_next_unit(capsys):
    waiting = [{"target": target, "kind": "mac", "reason": "timeout"} for target in ("a", "b")]
    first = page(device("a", status="partial"), device("b", status="partial"), pending=waiting)
    receipt = unit("mac")
    answers = iter([first, page(), page(device("b", receipt))])
    code, result, calls, _ = run(lambda *_: next(answers), capsys, inventory_group=["west"])
    assert [args.get("targets") for _, args in calls] == [None, ["a"], ["b"]]
    assert (code, result["status"], result["issues"]) == (2, "incomplete", [])
    failed, stored = result["units"]
    assert failed == {**waiting[0], "status": "failed", "trend": False}
    assert result["targets"] == [{"target": "a", "status": "failed", "reason": "no_units"}]
    assert stored["target"] == "b" and stored["trend"] and stored["snapshot_id"] == receipt["snapshot_id"]


@pytest.mark.parametrize("selection", [{"matched": 2}, {"returned": 0}, {"remaining": 1, "next_after": "a"}])
def test_continuation_counts_start_at_zero_and_cannot_page(capsys, selection):
    first = page(device("a", unit("mac", "failed")), device("b", unit("mac")),
                 pending=[{"target": "a", "kind": "mac", "reason": "timeout"}])
    answers = iter([first, page(device("a", unit("mac")), **selection)])
    code, result, calls, _ = run(lambda *_: next(answers), capsys)
    assert code == 2 and len(calls) == 2 and result["issues"] == ["invalid_response"]
    assert [u["trend"] for u in result["units"]] == [False, True]
    assert result["position"] == {"pages": 1, "next_after": None, "complete": True}


@pytest.mark.parametrize("size", [255, 256, 257])
@pytest.mark.parametrize("widths", [(4,), (1,), (1, 4, 2, 3)], ids=["four", "single", "variable"])
def test_two_sweeps_confirm_each_target_and_snapshot_id_once(capsys, size, widths):
    names = [f"s{i:03}" for i in range(1, size + 1)]
    for sweep in (1, 2):
        expected = [(name, f"hs_{sweep * 1000 + i:032x}") for i, name in enumerate(names)]
        cursors = []
        start = 0

        def handler(tool, args):
            nonlocal start
            assert tool == "history_capture"
            assert args == {"kinds": ["mac"], "inventory_groups": ["west"],
                            "timeout_seconds": capture.STATE_TIMEOUT_SECONDS,
                            **({"after": names[start - 1]} if start else {})}
            stop = min(size, start + widths[len(cursors) % len(widths)])
            cursors.append(args.get("after"))
            devices = [device(name, unit("mac", snapshot_id=identity)) for name, identity in expected[start:stop]]
            start = stop
            cursor = names[stop - 1] if stop < size else None
            return page(*devices, matched=size, remaining=size - stop, next_after=cursor)

        code, result, calls, _ = run(handler, capsys, kinds=["mac"], inventory_group=["west"])
        assert (code, result["status"], result["issues"]) == (0, "complete", [])
        assert [(u["target"], u["snapshot_id"]) for u in result["units"]] == expected
        assert all(u["trend"] for u in result["units"])
        assert len(calls) == len(cursors) == len(set(cursors))
        assert result["position"] == {"pages": len(calls), "next_after": None, "complete": True}
        if widths == (4,):
            assert len(calls) == {255: 64, 256: 64, 257: 65}[size]
        if widths == (1,):
            assert len(calls) == size
        if widths == (1, 4, 2, 3):
            assert len(calls) == {255: 102, 256: 103, 257: 103}[size]


def test_refusal_after_page_64_keeps_all_confirmations(capsys):
    def handler(name, args):
        index = int(args.get("after", "s000")[1:]) + 1
        if index == 65:
            raise Outage(503, AUDIT_DOWN)
        target = f"s{index:03}"
        return page(device(target, unit("mac", snapshot_id=f"hs_{index:032x}")),
                    matched=65, remaining=65 - index, next_after=target)

    code, result, calls, _ = run(handler, capsys)
    assert (code, len(calls), result["issues"]) == (2, 65, ["page_refused"])
    assert result["position"] == {"pages": 64, "next_after": "s064", "complete": False}
    assert [u["snapshot_id"] for u in result["units"]] == [f"hs_{i:032x}" for i in range(1, 65)]


def test_selection_counts_devices_including_failures_and_targets_without_units(capsys):
    first = page(device("a", status="failed"), device("b", status="partial"),
                 device("c", unit("mac"), unit("lldp")), next_after="c")
    last = page(device("d", unit("mac"), missing=[{"kind": "poe", "reason": "policy_scope"}]), matched=4)
    replies = iter([first, last])
    code, result, calls, _ = run(lambda *_: next(replies), capsys, target=list("abcd"))
    assert (code, len(calls), result["issues"]) == (2, 2, [])
    assert [entry["target"] for entry in result["targets"]] == ["a", "b"]
    assert [entry["target"] for entry in result["units"]] == ["c", "c", "d"]
    assert result["position"] == {"pages": 2, "next_after": None, "complete": True}
