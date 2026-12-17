"""Inputs of the FortiOS batch and stop functions (P/ft/adapter/batch.py, ported from A/execute.py 1.0.23).

``run_cases(impl)`` drives one implementation (the plugin in the test, the role original in the one-off parity run)
over the same fakes and returns plain outcomes. The expectations in test_ft_adapter_batch.py were recorded from the
original once and are compared literally."""
import json

from netops_core.plugins.ft.plan import fortios

NOT_FOUND = "entry is not found in table"
UUID = "abcdef01-2222-3333-4444-555555555555"
OTHER = "66666666-7777-8888-9999-000000000000"
CHANGE = "c0ffee00-0000-4000-8000-000000000001"
ADDRESS = '#config-version=FGT60F-7.0.5-FW-build0304-210000:opmode=0:vdom=0\n' + 'config firewall address\n    edit "a1"\n        set uuid %s\n        set subnet 192.0.2.1 255.255.255.255\n    next\nend\n'
BEFORE = ADDRESS % UUID
RESTORED = ADDRESS % OTHER
SAME = {"phase1name": "p1", "proposal": "aes128-sha1"}
CLOCK = "System time: Tue Dec 15 10:00:00 2026\n"
LATE = "System time: Tue Dec 15 10:06:00 2026\n"
PHASE2 = ('config vpn ipsec phase2-interface\n    edit "p2"\n        set phase1name "p1"\n        set proposal aes128-sha1\n'
          '    next\nend\n')


class Access:
    """Answers by command; an Exception value is raised; an unknown command reads as not found."""

    def __init__(self, answers=(), snapshot="", clock=CLOCK):
        self.answers = dict(answers)
        self.answers.setdefault("get system status", clock)
        self.text = snapshot
        self.line_guard = object()

    def query(self, command):
        value = self.answers.get(command, NOT_FOUND)
        if isinstance(value, Exception):
            raise value
        return value

    check_query = query

    def check_query_status(self, command):
        return 0, self.query(command)

    def apply(self, lines, spec):
        return len(lines)

    def snapshot(self):
        if isinstance(self.text, Exception):
            raise self.text
        return self.text


def outcome(call):
    try:
        return json.loads(json.dumps({"value": call()}))
    except Exception as exc:
        return {"raised": type(exc).__name__, "reasons": list(getattr(exc, "reasons", ())),
                "codes": list(getattr(exc, "reason_codes", ()))}


def record(fire_at="2026-12-15 10:05:00"):
    return {"change_id": CHANGE, "safeguard": {"fire_at": fire_at}, "plan": {"firmware": "7.0.5"}}


def present():
    """The stitch of the safeguard still exists: the cleanup cannot be verified."""
    name = fortios.safeguard_names(CHANGE)["stitch"]
    return {fortios.safeguard_queries(CHANGE)["stitch"]:
            'config system automation-stitch\n    edit "%s"\n    next\nend\n' % name}


def stop_cases(impl, stop, extra):
    out = {}
    plan = {"api_checksum": "0" * 64, "table": "x"}
    for name, access, verdict in (
            ("cleanup_unverified", Access(present()), "match"),
            ("late", Access(clock=LATE), "match"),
            ("clock_unreadable", Access({"get system status": OSError("down")}), "match"),
            ("state_unverified", Access(snapshot=OSError("gone")), "match"),
            ("state_changed", Access(snapshot="x"), "mismatch")):
        steps = impl.recorder(verdict)
        out[name] = outcome(lambda: stop(steps, access, record(), plan, "plan changed", ["plan_changed"], *extra))
        out[name]["steps"] = steps.log
        out[name]["guard_cleared"] = access.line_guard is None
    if stop == impl.stop_api:
        empty = {"show system api-user": "config system api-user\nend\n",
                 "diagnose sys ha checksum show global system.api-user": ""}
        for name, checksum in (("checksum_match", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                               ("checksum_changed", "0" * 64)):
            access, steps = Access(empty), impl.recorder("match")
            api = dict(plan, table="system api-user", api_checksum=checksum)
            out[name] = outcome(lambda: stop(steps, access, record(), api, "plan changed", ["plan_changed"]))
            out[name]["steps"] = steps.log
            out[name]["guard_cleared"] = access.line_guard is None
    return out


def run_cases(impl):
    out = {}
    step = {"firmware": "7.0.5 build0304", "table": "firewall address", "key": "a1"}
    plan = {"batch_steps": [step]}
    out["identity_match"] = outcome(lambda: impl.require_identity(plan, {1: UUID.upper()}, BEFORE))
    out["identity_other"] = outcome(lambda: impl.require_identity(plan, {1: OTHER}, BEFORE))
    out["identity_unjournaled"] = outcome(lambda: impl.require_identity(plan, {1: None}, BEFORE))
    out["identity_missing_entry"] = outcome(lambda: impl.require_identity(
        {"batch_steps": [dict(step, key="a2")]}, {1: UUID}, BEFORE))

    check = {"table": "firewall address", "key": "a1", "predicted": {"before": {"subnet": "192.0.2.1 255.255.255.255"}}}
    warning = {"warnings": [{"new_uuid": OTHER}]}
    restored = {'show firewall address "a1"': RESTORED}
    out["return_no_warning"] = outcome(lambda: impl.checked_return(Access(), check, {}))
    out["return_matches"] = outcome(lambda: impl.checked_return(Access(restored), check, warning))
    out["return_differs"] = outcome(lambda: impl.checked_return(
        Access(restored), dict(check, predicted={"before": {"subnet": ["192.0.2.1", "255.255.255.255"]}}), warning))
    out["return_wrong_uuid"] = outcome(lambda: impl.checked_return(
        Access({'show firewall address "a1"': BEFORE}), check, warning))

    out["api"] = stop_cases(impl, impl.stop_api, ())
    out["ipsec"] = stop_cases(impl, impl.stop_ipsec, ())

    p2 = {"table": fortios.PHASE2_TABLE, "key": "p2", "predicted": {"before": {"proposal": "aes128-sha1"}}}
    out["phase2_missing"] = outcome(lambda: impl.phase2(Access(), p2))
    shown = {"show vpn ipsec phase2-interface \"p2\"": PHASE2}
    out["phase2_unreadable"] = outcome(lambda: impl.phase2(Access({next(iter(shown)): OSError("down")}), p2))
    out["phase2_changed"] = outcome(lambda: impl.phase2(
        Access(shown), dict(p2, predicted={"before": {"proposal": "other"}})))
    out["phase2_same"] = outcome(lambda: impl.phase2(Access(shown), dict(p2, predicted={"before": SAME})))
    return out
