"""A schema transaction parses the whole snapshot once after each read and leaves the shared trees unchanged."""
from collections import Counter
from types import SimpleNamespace

import pytest

from test_schema_access import context
from test_schema_execute import runtime
from test_schema_plan import TEXT, op
from test_schema_runtime import request

from netops_admin import execute, plugin_host
from netops_core.plugins.ft.adapter import exec_schema_fortios
from netops_core.plugins.ft.identity import fortios as cli
from netops_core.plugins.ft.plan import fortios, schema_plan, schema_runtime


@pytest.fixture
def parsed(monkeypatch):
    """Texts of whole snapshots parsed after each read, and every shared tree with its text."""
    reads, shared, parse, parsed_text = [Counter()], [], cli.parse, fortios.parsed_text

    def counted(text, *args, **kwargs):
        if "config vdom" in text:
            reads[-1][str(text)] += 1
        return parse(text, *args, **kwargs)

    def watched(text):
        shared.append((str(text), parsed_text(text)))
        return shared[-1][1]

    monkeypatch.setattr(cli, "parse", counted)
    monkeypatch.setattr(fortios, "parsed_text", watched)

    def unchanged():
        assert shared
        for text, kept in shared:
            assert schema_plan._tree_state(kept.root) == schema_plan._tree_state(parse(text))

    return SimpleNamespace(reads=reads, unchanged=unchanged)


def test_one_snapshot_is_parsed_once_in_an_operation(tmp_path, monkeypatch, parsed):
    value, fake = runtime(tmp_path, monkeypatch)
    snapshot, observe = fake.snapshot, fake.observe

    def read():
        text = snapshot()
        parsed.reads.append(Counter())
        fortios.forget_parsed()
        return text

    def check(plan):
        # the check account parses its own answer, which is another read
        fake.snapshot, before = snapshot, Counter(parsed.reads[-1])
        try:
            return observe(plan)
        finally:
            fake.snapshot = read
            parsed.reads[-1] = before

    # the gate of the catalog is replaced in this fixture: it reads the tree as the real one does
    def audited(plan, text, *_args, **_kwargs):
        schema_runtime._clean(schema_runtime._shared(text), plan)
        return {}, {"fixture": True}

    fake.snapshot, fake.observe = read, check
    monkeypatch.setattr(schema_runtime, "audit_snapshot", audited)
    wanted = request([op(changes={"comment": "changed"})])

    def run(call):
        parsed.reads[:] = [Counter()]
        with fortios.parsed_texts():
            result = call()
        assert parsed.reads[1:] and all(count == 1 for read in parsed.reads for count in read.values()), [
            sorted(read.values()) for read in parsed.reads]
        parsed.unchanged()
        return result

    preview = run(lambda: execute.preview(value, "lab", wanted))
    assert preview["result"] == "ready", preview
    applied = run(lambda: execute.apply(value, "lab", wanted, expected_plan_sha256=preview["plan_sha256"]))
    assert applied["result"] == "confirmed", applied["steps"]
    undone = run(lambda: execute.undo(value, applied["change_id"], "operator undo"))
    assert undone["result"] == "confirmed", undone["steps"]


def test_every_read_of_the_schema_access_is_parsed_again(monkeypatch, parsed):
    target, *_ = context(monkeypatch)
    parts = {None: TEXT.split("config global\n", 1)[1].split("\nend\nconfig vdom", 1)[0] + "\n",
             "root": "config firewall address\nend\n", "VD1": "config firewall address\nend\n"}
    target.device.schema = {"vdoms": ["root", "VD1"]}
    target.lib, target.hostname = object(), "fixture"
    target.base.secret_tag_key = None
    monkeypatch.setattr(target, "_context", lambda domain, *_args, **_kwargs: parts[domain], raising=False)
    monkeypatch.setattr(schema_runtime.scoped_fortios, "views", lambda _library, _tree: None)

    with target.base.operation():
        first = target.snapshot()
        assert schema_runtime._shared(first) is schema_runtime._shared(first)
        assert parsed.reads[0][str(first)] == 1
        second = target.snapshot()
        assert second == first and parsed.reads[0][str(first)] == 2, "a new read is never taken from the store"
    schema_runtime._shared(first)
    schema_runtime._shared(first)
    assert parsed.reads[0][str(first)] == 4, "nothing outlives the operation"
    parsed.unchanged()


def test_the_fingerprint_of_the_accounts_leaves_the_shared_tree(parsed):
    access = SimpleNamespace(query=lambda _command: 'config system accprofile\nedit "limited"\nnext\nend\n')
    with fortios.parsed_texts():
        text = exec_schema_fortios._fingerprint_text(access, TEXT, host=plugin_host.host())
        assert "limited" in text and "accprofile" not in TEXT
        parsed.unchanged()


@pytest.mark.parametrize("text", [None, "config global\n"])
def test_unreadable_shared_snapshot_has_a_reason_code(text):
    from netops_core.api import Rejected

    with fortios.parsed_texts(), pytest.raises(Rejected) as caught:
        schema_runtime.observe_tree(text, {})
    assert caught.value.reason_codes == ["device_answer_unreadable"]
