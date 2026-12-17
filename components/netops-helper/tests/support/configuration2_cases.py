"""Inputs of the reference and parity tests of the stream and store units moved to Core and the Fortinet plugin
(m-hconfiguration2): `bounded_consumer`, `redact`, `store` (its option checks) and the constants of the line diff.

`CASES` lists the inputs of every unit. `call_k` runs the unit in `netops_core` / `netops_core.plugins.ft`;
`call_original` runs the unit of the Helper `configuration` module (1.0.23) and is used only by the one-off parity test
and by `record()`, which writes the pinned results `fixtures/k_parity/configuration2.json`. The tests that must outlive
the original read the pinned file and call `call_k` only. The stream redactor of the role and the metadata normalizer
are test doubles here (they stay in the role); a ValueError is a result too (`["error", text]`).
"""
from __future__ import annotations

import json
from pathlib import Path

from support.configuration1_cases import HEX, _content, _scope_auth
from support.k_parity import dec, enc

HERE = Path(__file__).resolve().parents[1]
PIN = HERE / "fixtures" / "k_parity" / "configuration2.json"
GOOD_META = {"config_scope": "all", "configuration_complete": True, "visibility_limitations": []}


def _cases():
    cases = {}
    cases["bounded_consumer"] = [
        ("ok", b"abc"), ("ok", b""), ("limit", b"x"), ("unverifiable", b"x"), ("incomplete", b"x"),
        ("value", b"x"), ("key", b"x"), ("ok", b"\x00\xff")]
    cases["redact"] = [
        ("text", "ok", ["pw"], "all", None), ("text", "ok", [], "system interface", "policy"),
        ("text", "ok", ("a", "b"), "all", None), ("text", "finish", ["pw"], "all", None),
        ("text", "feed", ["pw"], "all", None), ("text", "make", ["pw"], "all", None),
        ("bytes", "ok", [], "all", None), ("none", "ok", [], "all", None), ("text", "ok", [], "all", None),
        ("empty", "ok", [], "all", None), ("unicode", "ok", [], "all", None)]
    profiles = ["fortios-minimal-4", "fortios-full-3:" + HEX, "fortiadc-full-3:" + HEX, "fortios-full-2:" + HEX,
                "fortios-full-9:" + HEX, "bogus", None]
    cases["store"] = []
    for platform, ssh in (("fortios", "fortinet"), ("fortiadc", "fortiadc"), ("fortios", "fortiadc"),
                          ("linux", "fortinet")):
        for profile in profiles:
            for defaults in (False, True):
                for meta, hidden in ((None, 0), ("good", 0), ("bad", 0), (None, 2), ("good", 2)):
                    cases["store"].append((platform, ssh, profile, defaults, meta, hidden))
    cases["store"].append(("fortios", "fortinet", "fortios-minimal-4", 1, None, 0))
    cases["store"].append(("fortios", "fortinet", "fortios-full-3:" + HEX, "yes", None, 0))
    cases["constants"] = [()]
    return cases


CASES = _cases()


def _meta(kind):
    return None if kind is None else dict(GOOD_META) if kind == "good" else {"config_scope": "elsewhere"}


def _good_metadata(metadata):
    """A test double of the role's `_capture_metadata` (it stays in the role): accepts the good metadata only."""
    if metadata is None:
        return ()
    if metadata != GOOD_META:
        raise ValueError("invalid configuration visibility metadata")
    return tuple(sorted((key, str(value)) for key, value in metadata.items()))


def _hidden(module, count):
    hidden = module.HiddenRecords()
    for number in range(count):
        hidden.add(bytes([number + 1]) * 16, bytes([number + 9]) * 16)
    return hidden


def _fed(log, behavior):
    class Redactor:
        def __init__(self, forbidden, section, *, policy=None):
            log.append(["make", list(forbidden), section, policy])
            if behavior == "make":
                raise ValueError("redactor refused")

        def feed(self, data):
            log.append(["feed", data.hex()])
            if behavior == "feed":
                raise ValueError("feed refused")

        def finish(self):
            log.append(["finish"])
            if behavior == "finish":
                raise ValueError("finish refused")
            return "content", "hidden", 3

        def close(self):
            log.append(["close"])
    return Redactor


def _raw(kind, behavior):
    return {"text": "set password abc\n", "bytes": b"abc", "none": None, "empty": "",
            "unicode": "set description é中\n"}[kind]


def _consume(error_class, kind, data):
    seen = []

    def consumer(chunk):
        seen.append(chunk.hex())
        if kind == "limit":
            raise error_class("capture-limit-exceeded")
        if kind == "unverifiable":
            raise error_class("redaction-unverifiable")
        if kind == "incomplete":
            raise error_class("stream-incomplete")
        if kind == "value":
            raise ValueError("plain value error")
        if kind == "key":
            raise KeyError("k")
    return consumer, seen


def _consumed(feed_maker, error_class, ssh_limit, kind, data):
    consumer, seen = _consume(error_class, kind, data)
    try:
        feed_maker(consumer)(data)
        outcome = ["returned"]
    except ssh_limit:
        outcome = ["output-limit"]
    except error_class as error:
        outcome = ["redaction", error.reason, str(error)]
    except (ValueError, KeyError) as error:
        outcome = [type(error).__name__, str(error)]
    return ["value", outcome, seen]


def _json(value):
    """The JSON form of a result: tuples are lists."""
    if isinstance(value, (tuple, list)):
        return [_json(item) for item in value]
    return value


def _redacted(call, log):
    try:
        value = call()
        outcome = ["value", _json(value)]
    except ValueError as error:
        outcome = ["error", str(error)]
    return [outcome, log]


def _stored(profile_check, version, check, platform, ssh, profile, defaults, meta, hidden_module, hidden):
    """A stored snapshot answers with the metadata it keeps (``check`` returns them): a lost key shows."""
    try:
        profile_check(profile, platform)
        version(platform, profile)
        kept = check(profile, _hidden(hidden_module, hidden), defaults, _meta(meta))
        return ["value", "stored", _json(kept)]
    except ValueError as error:
        return ["error", str(error)]


def call_k(name, args):
    """The result of the unit in Core or the plugin, in JSON form."""
    from netops_core import config_stream, formats, ssh
    from netops_core.plugins.ft.disclosure import config_profile as profile_rules, config_store
    args = list(args)
    if name == "bounded_consumer":
        kind, data = args
        return _consumed(config_stream.bounded_consumer, formats.ConfigurationRedactionError,
                         ssh.OutputLimitError, kind, data)
    if name == "redact":
        kind, behavior, forbidden, section, policy = args
        log = []
        return _redacted(lambda: config_stream.redact(_raw(kind, behavior), forbidden, section,
                                                      redactor=_fed(log, behavior), policy=policy), log)
    if name == "store":
        platform, ssh_platform, profile, defaults, meta, hidden = args

        def check(profile_value, hidden_value, defaults_value, meta_value):
            checked = config_store.check_store(profile_value, hidden_value, defaults_value, meta_value,
                                               capture_metadata=_good_metadata)
            profile_rules.check_scope(_scope_auth(ssh_platform), platform)
            return checked
        return _stored(profile_rules.snapshot_profile, profile_rules.profile_redaction_version, check, platform,
                       ssh_platform, profile, defaults, meta, formats, hidden)
    if name == "constants":
        return ["value", _constants(config_stream, config_store)]
    raise KeyError(name)


def _constants(stream, store):
    return {"INCOMPARABLE": stream.INCOMPARABLE, "FORTIADC_VISIBILITY_MISMATCH": store.FORTIADC_VISIBILITY_MISMATCH,
            "LINE_DIFF_MAX_EDITS": stream.LINE_DIFF_MAX_EDITS, "LINE_DIFF_MAX_WORK": stream.LINE_DIFF_MAX_WORK,
            "DIFF_LIMIT_EXCEEDED": stream.DIFF_LIMIT_EXCEEDED, "_LINE_ENTRY_BYTES": stream._LINE_ENTRY_BYTES,
            "_BUDGET_EVERY": stream._BUDGET_EVERY, "_DIFF_ITEM_BYTES": stream._DIFF_ITEM_BYTES,
            "_DIFF_ARRAY_HEADER": stream._DIFF_ARRAY_HEADER, "_DIFF_BYTES_HEADER": stream._DIFF_BYTES_HEADER,
            "_DIFF_LIST_HEADER": stream._DIFF_LIST_HEADER, "_DIFF_LIST_SLOT": stream._DIFF_LIST_SLOT,
            "_DIFF_PAIR_BYTES": stream._DIFF_PAIR_BYTES, "_DIFF_RANGE_BYTES": stream._DIFF_RANGE_BYTES}


def call_original(name, args):
    """The result of the unit of the Helper module of 1.0.23 over the same input (parity and `record()` only)."""
    from netops_helper import config_buffers, configuration as c
    from netops_core import ssh
    args = list(args)
    if name == "bounded_consumer":
        kind, data = args
        return _consumed(c.bounded_consumer, c.ConfigurationRedactionError, ssh.OutputLimitError, kind, data)
    if name == "redact":
        kind, behavior, forbidden, section, policy = args
        log = []
        saved, c.StreamRedactor = c.StreamRedactor, _fed(log, behavior)
        try:
            return _redacted(lambda: c.redact(_raw(kind, behavior), forbidden, section, policy=policy), log)
        finally:
            c.StreamRedactor = saved
    if name == "store":
        platform, ssh_platform, profile, defaults, meta, hidden = args
        saved = c._capture_metadata, dict(c._SNAPSHOTS)
        c._capture_metadata = _good_metadata
        try:
            def check(profile_value, hidden_value, defaults_value, meta_value):
                identity = c.store(_scope_auth(ssh_platform), _content(config_buffers, "abc\n"), hidden_value, 0, "all",
                                   ("7.6.8", "1"), platform=platform, profile=profile_value,
                                   include_defaults=defaults_value, metadata=meta_value)
                return c._SNAPSHOTS[identity].metadata   # the normalized metadata of the stored snapshot
            return _stored(lambda *a: None, lambda *a: None, check, platform, ssh_platform, profile, defaults,
                           meta, config_buffers, hidden)
        finally:
            c._capture_metadata = saved[0]
            c._SNAPSHOTS.clear()
            c._SNAPSHOTS.update(saved[1])
    if name == "constants":
        from netops_helper import configuration as role
        return ["value", {key: getattr(role, key) for key in (
            "INCOMPARABLE", "FORTIADC_VISIBILITY_MISMATCH", "LINE_DIFF_MAX_EDITS", "LINE_DIFF_MAX_WORK",
            "DIFF_LIMIT_EXCEEDED", "_LINE_ENTRY_BYTES", "_BUDGET_EVERY", "_DIFF_ITEM_BYTES", "_DIFF_ARRAY_HEADER",
            "_DIFF_BYTES_HEADER", "_DIFF_LIST_HEADER", "_DIFF_LIST_SLOT", "_DIFF_PAIR_BYTES", "_DIFF_RANGE_BYTES")}]
    raise KeyError(name)


def record():
    """Write the pinned results of the original (run once on a test machine over the Helper at 1.0.23)."""
    data = {name: [{"in": enc(list(args)), "out": call_original(name, args)} for args in cases]
            for name, cases in CASES.items()}
    PIN.parent.mkdir(parents=True, exist_ok=True)
    PIN.write_text(json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    return {name: len(cases) for name, cases in data.items()}


def pinned():
    return {name: [(tuple(dec(case["in"])), case["out"]) for case in cases]
            for name, cases in json.loads(PIN.read_text(encoding="utf-8")).items()}
