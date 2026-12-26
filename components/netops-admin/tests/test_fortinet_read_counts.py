"""How often one Admin operation reads and masks the whole Fortinet configuration, on the real SSH path."""
from collections import Counter
import contextlib
import hashlib

import pytest

from netops_admin import access, audit_gate, execute
from netops_core.plugins.ft.adapter import access as ft_access
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.identity import dialog, fortios as cli
from netops_core.plugins.ft.plan import fortios, fortios_write_scope, prediction
from test_fortinet_ssh_operation import count, wired  # noqa: F401 (pytest fixture)

WHOLE = {"fortios": "show", "fortiadc": "show full-configuration"}


@pytest.fixture
def seen(monkeypatch):
    """The commands sent through the session and the maskings of a whole FortiOS configuration."""
    commands, masked = Counter(), []
    write, redact = dialog._FortinetSession._write_input, fortios_redact.redact

    def sent(shell, data, deadline):
        if data.strip():
            commands[data.decode().rstrip("\n")] += 1
        return write(shell, data, deadline)

    def masking(text, *args, **kwargs):
        if not isinstance(text, fortios_redact.Public) and "#config-version" in text[:200]:
            masked.append(text)
        return redact(text, *args, **kwargs)

    monkeypatch.setattr(dialog._FortinetSession, "_write_input", sent)
    monkeypatch.setattr(fortios_redact, "redact", masking)

    def take(platform):
        result = commands[WHOLE[platform]], len(masked)
        commands.clear()
        masked.clear()
        return result

    return take


def test_whole_configuration_reads_and_maskings_per_operation(wired, seen):  # noqa: F811
    runtime, name, change, _, _ = wired
    platform = runtime.config.devices[name].platform
    # as Runtime opens it: with the key of the secret tags, the audit masks its input again
    runtime.access_factory = execute._keyed(access.DeviceAccess, runtime.store)
    # FortiOS writes read it before the change, after it, before the confirmation and after the safeguard is gone.
    write = 4 if platform == "fortios" else 2
    counts, logins = {}, {}

    def done(operation):
        counts[operation] = seen(platform)
        logins[operation] = count(wired, operation)[0]

    preview = execute.preview(runtime, name, change())
    assert preview["result"] == "ready", preview
    done("preview")
    applied = execute.apply(runtime, name, change(), expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied["steps"]
    done("apply")
    undone = execute.undo(runtime, applied["change_id"], "restore fixture")
    assert undone["result"] == "confirmed", undone["steps"]
    done("undo")
    print(platform, counts, logins)
    assert set(logins.values()) == {2}
    reads = {operation: shown for operation, (shown, _) in counts.items()}
    assert reads["preview"] == 1 and reads["apply"] == reads["undo"] == write
    if platform == "fortios":
        # the audit uses the masked form of the same read
        assert all(masks <= shown for shown, masks in counts.values()), counts


@pytest.mark.parametrize("wired", ["fortios"], indirect=True)
def test_the_masked_form_is_kept_only_within_the_operation(wired):  # noqa: F811
    runtime, name, _, _, _ = wired
    target = runtime.access_factory(runtime.config.devices[name])
    assert target._fortinet_public is None
    with target.operation():
        public, raw = target.snapshot_for_audit()
        kept = list(target._fortinet_public.values())
        assert kept == [public] and isinstance(kept[0], fortios_redact.Public)
        # the keys carry a digest, never the configuration
        assert all(raw not in map(str, name) for name in target._fortinet_public)
        host = execute.plugin_host.host()
        assert ft_access.public_fortios(host, target, raw, public.firmware) is public
        # another text or another identity is masked by itself
        assert ft_access.public_fortios(host, target, raw + "\n") is not public
        assert ft_access.public_fortios(host, target, raw, "another firmware") is not public
    assert target._fortinet_public is None


@pytest.fixture
def phases(monkeypatch):
    """The whole FortiOS configurations parsed after each read of the device, and every shared tree with its text."""
    reads, shared = [Counter()], []
    write = dialog._FortinetSession._write_input

    def sent(shell, data, deadline):
        if data == b"show\n":
            reads.append(Counter())
        return write(shell, data, deadline)

    def counted(name, function):
        def call(text, *args, **kwargs):
            if "#config-version" in text[:200]:
                reads[-1][name, hashlib.sha256(text.encode()).hexdigest()] += 1
            return function(text, *args, **kwargs)
        return call

    monkeypatch.setattr(dialog._FortinetSession, "_write_input", sent)
    monkeypatch.setattr(cli, "parse", counted("parse", cli.parse))
    monkeypatch.setattr(fortios, "_repetitions", counted("repetitions", fortios._repetitions))
    if hasattr(fortios, "parsed_text"):
        parsed_text = fortios.parsed_text

        def watched(text):
            shared.append((str(text), parsed_text(text)))
            return shared[-1][1]

        monkeypatch.setattr(fortios, "parsed_text", watched)

    def take():
        done, trees = reads[1:], list(shared)
        assert not reads[0]
        reads[:] = [Counter()]
        shared.clear()
        return done, trees

    return take


@pytest.mark.parametrize("wired", ["fortios"], indirect=True)
def test_one_text_is_parsed_once_after_each_read(wired, phases):  # noqa: F811
    runtime, name, change, _, _ = wired
    runtime.access_factory = execute._keyed(access.DeviceAccess, runtime.store)
    done = {}
    preview = execute.preview(runtime, name, change())
    assert preview["result"] == "ready", preview
    done["preview"] = phases()
    applied = execute.apply(runtime, name, change(), expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied["steps"]
    done["apply"] = phases()
    undone = execute.undo(runtime, applied["change_id"], "restore fixture")
    assert undone["result"] == "confirmed", undone["steps"]
    done["undo"] = phases()
    for operation, (reads, _) in done.items():
        counts = [Counter(kind for (kind, _), n in read.items() for _ in range(n)) for read in reads]
        print(operation, [dict(item) for item in counts])
        assert reads and all(times == 1 for read in reads for times in read.values()), (operation, counts)
        # every read is parsed anew, also when it returns the text of the read before it
        assert all(item["parse"] for item in counts), (operation, counts)
        # the plan reads two texts: the configuration and its prediction
        assert counts[0]["parse"] == 2 and all(item["parse"] == 1 for item in counts[1:]), (operation, counts)
    # neither the prediction nor a rule of the audit changed a shared tree
    # the preview of an undo asks for the save mode after the operation too
    change_id = execute.apply(runtime, name, change(request_id="undo-preview"), expected_plan_sha256=execute.preview(
        runtime, name, change(request_id="undo-preview"))["plan_sha256"])["change_id"]
    phases()
    execute.preview_undo(runtime, change_id, "restore fixture")
    (read,), _ = phases()
    assert set(read.values()) == {1}, read
    trees = [item for _, kept in done.values() for item in kept]
    assert trees and all(parsed.root == cli.parse(text) for text, parsed in trees)


@pytest.mark.parametrize("wired", ["fortios"], indirect=True)
def test_a_parsed_configuration_does_not_outlive_the_operation(wired):  # noqa: F811
    runtime, name, _, _, _ = wired
    target = runtime.access_factory(runtime.config.devices[name])
    with pytest.raises(LookupError):
        with target.operation():
            _, raw = target.snapshot_for_audit()
            first = fortios.parsed_text(raw)
            assert fortios.parsed_text(raw) is first and fortios.shared_tree(raw) is first.root
            # the text is told apart as a whole, and neither the keys nor the repr carry any of it
            assert fortios.parsed_text(raw + "\n") is not first
            kept = fortios._PARSED.get()
            assert all(type(key) is bytes and len(key) == 32 for key in kept)
            assert repr(first) == "<ParsedText>"
            # the next read of the same text is parsed again
            assert target.snapshot() == raw and fortios.parsed_text(raw) is not first
            raise LookupError
    assert kept == {} and fortios._PARSED.get() is None
    assert fortios.parsed_text(raw) is not fortios.parsed_text(raw)


@pytest.mark.parametrize("wired", ["fortios"], indirect=True)
def test_the_shared_tree_gives_the_same_prediction_and_findings(wired):  # noqa: F811
    runtime, name, change, _, _ = wired
    device = runtime.config.devices[name]
    target = runtime.access_factory(device)
    with target.operation():
        text = target.snapshot()
    approved = execute.preview(runtime, name, change())["plan_sha256"]
    plan = execute.apply(runtime, name, change(), expected_plan_sha256=approved)["plan"]

    def results():
        after = prediction.snapshot_after(text, plan, host=execute.plugin_host.host())
        before = audit_gate.baseline("fortios", text, name, device.audit_policy)
        return (after, before, audit_gate.evaluate("fortios", after, device.audit_policy, plan["table"], before),
                audit_gate.new_blocking("fortios", before, after, name, device.audit_policy),
                fortios.Snapshot(text, requests=execute.plugin_host.host().request).rest_digest(plan["table"], plan["key"]))

    alone = results()
    with fortios.parsed_texts():
        assert results() == alone == results()
        assert fortios.shared_tree(text) == cli.parse(text)


def test_an_own_tree_is_equal_and_independent():
    tree = cli.parse('config system dhcp server\nedit 7\nset lease-time 60\nconfig ip-range\nedit 1\nset start-ip 192.0.2.1\n'
                     'next\nend\nnext\nend\n')
    own = fortios.own_tree(tree)
    assert own == tree
    server = own.section("system dhcp server").entries["7"]
    server.attrs.clear()
    server.section("ip-range").entries.clear()
    assert tree != own and tree.section("system dhcp server").entries["7"].section("ip-range").entries["1"].attrs


def test_a_vdom_configuration_is_parsed_once_for_its_scope_and_its_tables(monkeypatch):
    header = "#config-version=FGT80F-8.0.3-FW-build0253-0:opmode=0:vdom=1"
    text = fortios_write_scope.compose(header, "branch", 'config firewall address\nedit "web"\nset subnet 192.0.2.1 '
                                       "255.255.255.255\nnext\nend\n", "config system global\nset vdom-mode multi-vdom\nend\n")
    parsed, parse = [], cli.parse
    monkeypatch.setattr(cli, "parse", lambda text: parsed.append(text) or parse(text))
    operation = getattr(fortios, "parsed_texts", contextlib.nullcontext)
    with operation():
        for _ in range(2):
            snapshot = fortios.Snapshot(text, vdom="branch", requests=execute.plugin_host.host().request)
            assert list(snapshot.entries("firewall address")) == ["web"]
    assert parsed == [text]


def test_secret_object_rest_leaves_the_shared_snapshot_intact():
    from fake_fortios import FakeFortiOS
    from netops_core.plugins.ft.adapter.secret_object import Observation

    text = FakeFortiOS().snapshot() + 'config user local\n    edit "example"\n        set type password\n    next\nend\n'
    plan = {"table": "user local", "key": "example", "firmware": "8.0.0 build0167"}
    with fortios.parsed_texts():
        observation = Observation(text, plan, host=execute.plugin_host.host())
        tree = fortios.shared_tree(observation.public)
        assert observation.entry is not None and observation.snapshot.root is tree
        observation.rest()
        assert "example" in tree.section("user local").entries
