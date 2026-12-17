"""Inputs of the pinned overview cases (shared by the one-off pin generator and the module tests).

A case builds its inputs from the model namespace `m` (ReadSpec, ReadResult, DeviceFacts, Scope) and calls the
function under test through the backend `b`. The pins in `fixtures/overview_pins.json` were recorded from the
Helper 1.0.23 originals with the same cases; the tests compare the K module with those stored values.
"""
from __future__ import annotations

import dataclasses
from threading import Event
from types import SimpleNamespace

SECRETS = ["s3cret-token"]
# What the Fortinet adapter module declares for the common frame (the Helper 1.0.23 original derived these always).
FT_EXPIRY = {"fortiguard": "fortiguard"}


def fake_redact(value, secrets=()):
    import json
    text = json.dumps(value)
    for secret in secrets:
        text = text.replace(secret, "***")
    return json.loads(text)


def dump(value):
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {"__": type(value).__name__, **{f.name: dump(getattr(value, f.name)) for f in dataclasses.fields(value)}}
    if isinstance(value, dict):
        return {str(k): dump(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [dump(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(dump(v) for v in value)
    if type(value).__name__ == "mappingproxy":
        return dump(dict(value))
    return value


def call(function, *args):
    try:
        return {"ok": dump(function(*args))}
    except Exception as error:  # the pinned behaviour includes the refusals
        return {"error": [type(error).__name__, str(error)]}


def specs(m):
    return {
        "identity": m.ReadSpec("identity", "system_status", ("identity",)),
        "ifs": m.ReadSpec("ifs", "interfaces", ("interfaces", "model"), requires=("identity",)),
        "hw": m.ReadSpec("hw", "hardware", ("temperatures", "fans", "power"), requires=("identity",), cost=2),
        "rest": m.ReadSpec("rest", "switch_status", ("managed",), transport="https"),
        "lic": m.ReadSpec("lic", "licenses", ("licenses", "fortiguard"), parameters={"a": "b"}),
    }


def reads(m, kind="ok"):
    s = specs(m)
    base = {
        "identity": m.ReadResult(s["identity"], "ok", 5, "2026-01-01T00:00:00.000Z", None, "text", None, None, "reachable"),
        "ifs": m.ReadResult(s["ifs"], "ok", 7, "2026-01-01T00:00:01.000Z", None, "eth", None, None, "reachable"),
        "hw": m.ReadResult(s["hw"], "ok", 9, "2026-01-01T00:00:02.000Z", None, "hw", None, None, "reachable"),
        "lic": m.ReadResult(s["lic"], "ok", 9, "2026-01-01T00:00:02.000Z", None, "lic", None, None, "reachable"),
    }
    if kind == "unparsed":
        base["hw"] = dataclasses.replace(base["hw"], status="incomplete", reason="unparsed", text="No hardware")
        base["lic"] = m.ReadResult(s["lic"], "not_run", reason="unparsed", retry_after_seconds=3)
    if kind == "skipped":
        base = {k: m.ReadResult(v.spec, "not_run", reason="read_limit", retry_after_seconds=1 if k == "hw" else None)
                for k, v in base.items()}
    if kind == "dependent":
        base["ifs"] = m.ReadResult(s["ifs"], "not_run", reason="timeout")
        base["identity"] = m.ReadResult(s["identity"], "empty", 5, "2026-01-01T00:00:00.000Z", "not_applicable", "t",
                                        None, None, "unreachable")
    return base


def device_row(target, status="partial", **extra):
    row = {"target": target, "platform": "fortinet", "status": status, "reachability": "reachable",
           "duration_ms": 12, "version": "7.6", "model": None, "uptime_seconds": None, "cpu": None, "memory": None,
           "temperatures": None, "fans": None, "power": None, "poe": None,
           "interfaces": {"scope": "device", "admin_up_down": None, "with_errors": None},
           "redundancy": None, "licenses": None, "fortiguard": None, "managed": None,
           "reads": [], "missing": [], "findings": []}
    row.update(extra)
    return row


def big_row(target, reads_count=70, items=70):
    row = device_row(target, "complete", managed=[{"status": "complete"}] * 3)
    row["reads"] = [{"id": f"r{i}", "status": "ok" if i % 5 else "not_run"} for i in range(reads_count)]
    row["temperatures"] = [{"name": f"t{i}", "state": "ok", "read_ids": [f"r{i}", f"r{(i + 1) % 80}", "gone"]}
                           for i in range(items)]
    row["findings"] = [{"code": "x", "severity": "warning", "field": "temperatures", "read_ids": [f"r{i * 5}"]}
                       for i in range(items)]
    row["missing"] = [{"field": f"f{i}", "reason": "unparsed", "read_id": f"r{i}" if i % 3 else "nope"}
                      for i in range(items)]
    row["fans"] = [{"name": "f", "field": "managed[7].x"}, {"name": "g", "field": "managed[1].x"}]
    return row


def facts_ok(m):
    return m.DeviceFacts(
        fields={"version": "7.6", "model": None, "interfaces": {"scope": "device", "admin_up_down": [
            {"name": "port1", "read_ids": ["ifs"]}, {"name": "port2"}],
            "with_errors": [{"name": "port3", "counters": {"rx": 3, "tx": 0}, "read_ids": ["ifs"]},
                            {"name": "port4", "counters": {"rx": 0}}]},
            "temperatures": [{"name": "t1", "state": "failed", "read_ids": ["hw"]}],
            "fans": [{"name": "f1", "state": "warning"}], "power": [{"name": "p", "state": "ok"}],
            "redundancy": [{"kind": "ha", "state": "degraded", "read_ids": ["identity"]}],
            "licenses": [{"name": "L1", "state": "valid", "expires_on": "1999-01-01", "read_ids": ["lic"]},
                         {"name": "L2", "state": "valid", "expires_on": "2999-01-01"}],
            "fortiguard": [{"name": "G", "state": "expired"}],
            "managed": [{"interfaces": {"admin_up_down": [{"name": "m1"}]}, "status": "complete"}]},
        missing=[{"field": "model", "reason": "unparsed", "read_id": "ifs"}],
        findings=[{"code": "own", "severity": "info", "field": "version", "read_ids": ["identity"]}])


def builders(m, kind):
    """Facts the fake adapter returns for the named assembly case."""
    if kind == "ok":
        return facts_ok(m)
    if kind == "nulls":
        return m.DeviceFacts(fields={"version": "1"})
    if kind == "complete":
        return m.DeviceFacts(fields={"version": "1", "model": "x", "interfaces": {"admin_up_down": [],
                                                                                    "with_errors": []},
                                     "temperatures": [], "fans": [], "power": [], "licenses": [], "fortiguard": []})
    if kind == "answered":
        return m.DeviceFacts(fields={"version": "1", "model": "x"}, answered_reads={"hw": "empty", "lic": "not_applicable"})
    if kind == "incomplete":
        return m.DeviceFacts(fields={"version": "1", "model": "x"}, incomplete_reads=("ifs",))
    if kind == "bad_type":
        return {"fields": {}}
    if kind == "bad_field":
        return m.DeviceFacts(fields={"bogus": 1})
    if kind == "bad_nan":
        return m.DeviceFacts(fields={"cpu": {"v": float("nan")}})
    if kind == "bad_reason":
        return m.DeviceFacts(missing=[{"field": "model", "reason": "weird"}])
    if kind == "bad_finding":
        return m.DeviceFacts(findings=[{"field": "model", "code": 1, "severity": "info"}])
    if kind == "bad_incomplete":
        return m.DeviceFacts(incomplete_reads=("unknown",))
    if kind == "bad_answered":
        return m.DeviceFacts(answered_reads={"hw": "maybe"})
    if kind == "bad_managed":
        return m.DeviceFacts(fields={"managed": ["x"]})
    if kind == "bad_ref":
        return m.DeviceFacts(fields={"temperatures": [{"read_ids": [1]}]})
    raise KeyError(kind)


ASSEMBLY = (("ok", "ok"), ("nulls", "ok"), ("complete", "ok"), ("answered", "unparsed"), ("incomplete", "ok"),
            ("bad_type", "ok"), ("bad_field", "ok"), ("bad_nan", "ok"), ("bad_reason", "ok"), ("bad_finding", "ok"),
            ("bad_incomplete", "ok"), ("bad_answered", "ok"), ("bad_managed", "ok"), ("bad_ref", "ok"),
            ("raises", "ok"), ("nulls", "skipped"), ("complete", "dependent"))


def _nested(levels):
    top = []
    node = top
    for _ in range(levels - 1):
        node.append([])
        node = node[0]
    return top


def plain_values():
    deep = _nested(41)
    return {"deep33": _nested(33), "deep34": _nested(34),
        "scalars": {"a": None, "b": True, "c": 3, "d": "x", "e": 1.5, "f": [1, (2, 3)]},
        "nan": {"a": float("nan")}, "inf": [float("inf")], "set": {"a": {1}}, "intkey": {1: "a"},
        "field": {"field": 3}, "read_id": {"read_id": ["a"]}, "read_ids": {"read_ids": ["a", 1]},
        "read_ids_ok": {"read_ids": ("a", "b"), "field": "f"}, "deep": deep, "bytes": b"x",
    }


def plan(count=2, width=1, **override):
    rows = [{"target": f"sw{i:0{width}d}", "platform": "fortinet", "reason": None, "context": None, "steps": []}
            for i in range(count)]
    value = {"rows": rows, "selection": {"returned": count, "remaining": 0, "unverified": 0},
             "started_at": "2026-01-01T00:00:00.000Z", "secrets": list(SECRETS)}
    value.update(override)
    return value


def cases(m, b):
    """name -> result of calling the function under test; `b` is a backend with the K function names."""
    out = {}
    s = specs(m)
    for code in ("auth", "name_invalid", "host_key_mismatch", "host_key_unavailable", "negotiation",
                 "connection_refused", "unreachable", "dns", "timeout", "output_limit", "disconnected",
                 "transport_failure", "ssh_unavailable", "other", None):
        out[f"transport_result:{code}"] = call(b.transport_result, code)
    for reason in ("unparsed", "truncated", "source_limit", "timeout", "policy_scope"):
        out[f"read_status:{reason}"] = call(b.read_status, reason)
    out["skipped"] = call(b.skipped, s["ifs"], "timeout", 4)
    out["skipped:plain"] = call(b.skipped, s["ifs"], "policy_scope")
    wires = [s[k].wire() for k in ("identity", "ifs")]
    rows = lambda **change: {"steps": [{"spec": dict(wire), "reason": None} for wire in wires]} | change
    out["selected_steps:ok"] = call(lambda: list(b.selected_steps(rows(), (s["identity"], s["ifs"]))))
    out["selected_steps:count"] = call(lambda: list(b.selected_steps({"steps": []}, (s["identity"],))))
    out["selected_steps:key"] = call(lambda: list(b.selected_steps(
        {"steps": [{"spec": dict(wires[0]), "reason": None, "extra": 1}]}, (s["identity"],))))
    out["selected_steps:type"] = call(lambda: list(b.selected_steps({"steps": ["x"]}, (s["identity"],))))
    out["selected_steps:reason"] = call(lambda: list(b.selected_steps(
        {"steps": [{"spec": dict(wires[0]), "reason": "bogus"}]}, (s["identity"],))))
    out["selected_steps:differs"] = call(lambda: list(b.selected_steps(
        {"steps": [{"spec": {**wires[0], "cost": 9}, "reason": None}]}, (s["identity"],))))
    out["selected_steps:retry"] = call(lambda: list(b.selected_steps(
        {"steps": [{"spec": dict(wires[0]), "reason": "timeout", "retry_after_seconds": 2}]}, (s["identity"],))))
    for name, value in plain_values().items():
        out[f"plain:{name}"] = call(b.plain, value)
    for kind in ("ok", "answered", "incomplete", "nulls", "bad_type", "bad_field", "bad_nan", "bad_reason",
                 "bad_finding", "bad_incomplete", "bad_answered", "bad_managed", "bad_ref"):
        out[f"validated:{kind}"] = call(b.validated, builders(m, kind), reads(m))
    out["validated:findings_type"] = call(b.validated, m.DeviceFacts(findings="x"), reads(m))
    out["validated:missing_entry"] = call(b.validated, m.DeviceFacts(missing=[{"reason": "unparsed"}]), reads(m))
    out["validated:answered_type"] = call(b.validated, m.DeviceFacts(answered_reads=["hw"]), reads(m))

    def answered_case(facts_kind, read_kind):
        values = reads(m, read_kind)
        facts = builders(m, facts_kind)
        b.answered(values, facts.answered_reads, facts.incomplete_reads)
        return values
    out["answered:unparsed"] = call(answered_case, "answered", "unparsed")
    out["answered:dependent"] = call(answered_case, "nulls", "dependent")
    out["answered:incomplete_hw"] = call(lambda: (lambda v: (b.answered(v, {"hw": "empty"}, ("hw",)), v)[1])(
        reads(m, "unparsed")))
    row = {"a": {"b": {"c": 1}}, "d": 2}
    for field in ("a.b.c", "a.b", "d.x", "z", "a.x.y"):
        out[f"field_value:{field}"] = call(b.field_value, row, field)
    for kind in ("ok", "unparsed", "skipped"):
        def nulls(kind=kind):
            data = device_row("sw", missing=[{"field": "model", "reason": "unparsed"}] if kind == "unparsed" else [])
            b.unexplained_nulls(data, reads(m, kind))
            return data["missing"]
        out[f"unexplained_nulls:{kind}"] = call(nulls)

    def nulls_device():
        data = device_row("sw", missing=[{"field": "device", "reason": "internal_error"}])
        b.unexplained_nulls(data, reads(m))
        return data["missing"]
    out["unexplained_nulls:device"] = call(nulls_device)

    def nulls_firmware():
        data = device_row("sw")
        spec = m.ReadSpec("fw", "version", ("firmware_support", "x.y"))
        b.unexplained_nulls(data, {"fw": m.ReadResult(spec, "ok", reason=None)})
        return data["missing"]
    out["unexplained_nulls:firmware"] = call(nulls_firmware)

    def cut(count, missing=None):
        data = device_row("sw", "complete", missing=list(missing or []))
        b.cut_marker(data, count)
        return data
    out["cut_marker:0"] = call(cut, 0)
    out["cut_marker:3"] = call(cut, 3)
    out["cut_marker:again"] = call(cut, 2, [{"field": "device", "reason": "output_limit", "omitted_count": 5}])
    out["cut_marker:other"] = call(cut, 2, [{"field": "x", "reason": "output_limit"}])
    for maximum in (64, 10, 3):
        def clean(maximum=maximum):
            data = big_row("sw")
            b.clean_details(data, maximum)
            return data
        out[f"clean_details:{maximum}"] = call(clean)

    def clean_default():
        data = big_row("sw")
        b.clean_details(data)
        return data
    out["clean_details:default"] = call(clean_default)

    def bound(count, **kw):
        result = {"devices": [big_row(f"sw{i}", **kw) for i in range(count)]}
        b.size_bound(result)
        return [[len(x["reads"]), x["status"], len(x["missing"])] for x in result["devices"]] + [result["devices"][0]]
    out["size_bound:small"] = call(bound, 1)
    out["size_bound:many"] = call(bound, 64)

    def bound_big():
        pad = "x" * 3000
        result = {"devices": [big_row(f"sw{i}") for i in range(20)]}
        for row in result["devices"]:
            row["version"] = pad
            row["temperatures"] = [{"name": pad, "state": "ok", "read_ids": ["r1"]}] * 60
        b.size_bound(result)
        return result
    out["size_bound:trim"] = call(bound_big)
    out["summary:empty"] = call(b.summary, [])
    out["summary:rows"] = call(b.summary, [
        device_row("a", "complete", findings=[{"severity": "info"}, {"severity": "warning"}, {"severity": "?"}, {}]),
        device_row("b", "partial", reachability="unknown", findings=[{"severity": "critical"}]),
        device_row("c", "partial", reachability="unreachable")])
    out["summary:badstatus"] = call(b.summary, [device_row("a", "weird")])
    for kind, read_kind in ASSEMBLY:
        def assemble(kind=kind, read_kind=read_kind):
            if kind == "raises":
                def run(scope, values):
                    raise RuntimeError("boom")
                module = SimpleNamespace(assemble=run)
            else:
                facts = builders(m, kind)
                module = SimpleNamespace(assemble=lambda scope, values: facts, EXPIRY_FINDINGS=FT_EXPIRY)
            scope = m.Scope("fortinet", ("system_status",), {}, (), False)
            data = b.assemble_row("sw1", scope, module, reads(m, read_kind), b.future())
            if data["duration_ms"] is not None:
                data["duration_ms"] = "measured"
            return data
        out[f"assemble_row:{kind}:{read_kind}"] = call(assemble)
    out["derive_findings:ok"] = call(lambda: b.derive_findings(device_row("sw", **facts_ok(m).fields), reads(m)))
    out["derive_findings:none"] = call(lambda: b.derive_findings(device_row("sw"), reads(m, "skipped")))
    out["derive_findings:bad"] = call(lambda: b.derive_findings(device_row("sw", licenses=[{"state": "valid",
                                                                                            "expires_on": "x"}]), reads(m)))
    for label, value in (("ok", plan()), ("empty", plan(0)), ("count", plan(2, selection={"returned": 1})),
                         ("order", plan(2, rows=list(reversed(plan()["rows"])))),
                         ("dup", plan(2, rows=[plan()["rows"][0]] * 2)),
                         ("type", plan(2, rows="x")),
                         # the limit alone: 65 unique targets in the right order, nothing else is wrong
                         ("many", plan(65, 2)), ("limit", plan(64, 2))):
        out[f"check_plan:{label}"] = call(lambda value=value: (b.check_plan(value), "valid")[1])
    for label, value in (("missing_key", {"selection": {}}),):
        out[f"check_plan:{label}"] = call(lambda value=value: (b.check_plan(value), "valid")[1])
    return out


def output_cases(m, b):
    """Page assembly from finished rows: `b.output(plan, completed, secrets, strict)`."""
    out = {}
    done = {"sw0": device_row("sw0", "complete", model="m-s3cret-token"),
            "sw1": device_row("sw1", findings=[{"code": "c", "severity": "warning", "field": "x", "read_ids": ["r"]}],
                              reachability="unknown")}
    def output(label, value, completed, strict, **kw):
        def run():
            result = b.output(value, {k: dict(v) for k, v in completed.items()}, list(value["secrets"]), strict)
            result["finished_at"] = "set" if result["finished_at"] else None
            return result
        out[f"output:{label}"] = call(run)
    output("plain", plan(), done, set())
    output("strict", plan(), done, {"sw1"})
    # Only complete rows: the page is partial because of the selection alone.
    whole = {"sw0": device_row("sw0", "complete", model="m-s3cret-token"), "sw1": device_row("sw1", "complete")}
    output("complete", plan(), whole, set())
    output("remaining", plan(selection={"returned": 2, "remaining": 3, "unverified": 0}), whole, set())
    output("unverified", plan(selection={"returned": 2, "remaining": 0, "unverified": 1}), whole, set())
    output("empty", plan(0), {}, set())
    output("invalid", plan(), {k: {**v, "status": "weird"} for k, v in done.items()}, set())
    return out


def page_cases(p):
    """Record pages: `p` has validate and page."""
    out = {}
    for args in ((100, 0, 16000), (1, 0, 1000), (500, 8_000_000, 48000), (0, 0, 16000), (501, 0, 16000), (5, -1, 16000),
                 (5, 8_000_001, 16000), (5, 0, 999), (5, 0, 48001), (True, 0, 16000), (5.0, 0, 16000), ("5", 0, 16000)):
        out[f"validate:{args}"] = call(p.validate, *args)
    out["validate:default"] = call(p.validate)
    records = [{"n": i, "name": f"port{i}", "pad": "x" * 40} for i in range(60)]
    result = {"ok": True, "target": "sw", "records": records, "coverage": {"returned": 0}, "counts": {"records": {"total": 60}}}
    fresh = lambda: {**result, "records": list(records), "coverage": {"returned": 0},
                     "counts": {"records": {"total": 60}}}
    for label, kwargs in (("default", {}), ("limit", {"limit": 7}), ("offset", {"limit": 7, "offset": 55}),
                          ("beyond", {"offset": 70}), ("bytes", {"max_bytes": 1500}), ("tiny", {"max_bytes": 1000, "limit": 500})):
        out[f"page:{label}"] = call(lambda kwargs=kwargs: p.page(fresh(), **kwargs))
    out["page:invalid"] = call(lambda: p.page(fresh(), limit=0))
    out["page:oversized_row"] = call(lambda: p.page({"target": "sw", "records": [{"big": "y" * 2000}]}, max_bytes=1000))
    out["page:oversized_meta"] = call(lambda: p.page({"target": "z" * 2000, "records": []}, max_bytes=1000))
    two = {"target": "sw", "a": [{"i": i} for i in range(5)], "b": [{"j": j} for j in range(5)], "counts": {"a": {}, "b": {}}}
    for label, kwargs in (("all", {}), ("cross", {"limit": 4, "offset": 3}), ("second", {"limit": 3, "offset": 6})):
        out[f"page:fields:{label}"] = call(lambda kwargs=kwargs: p.page({**two, "a": list(two["a"]), "b": list(two["b"]),
                                                                         "counts": {"a": {}, "b": {}}}, ("a", "b"), **kwargs))
    out["page:missing_field"] = call(lambda: p.page({"target": "sw"}, ("records",)))
    return out
