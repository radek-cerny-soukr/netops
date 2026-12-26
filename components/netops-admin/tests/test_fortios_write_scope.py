"""Profile writes over the production DeviceAccess and the Fortinet SSH fixture."""
from netops_core import api as plugin_api
from dataclasses import replace
import json
from pathlib import Path

import pytest

from conftest import request_bytes
from fake_fortios import FakeFortiOS
from fortinet_ssh_fixture import Counter
from test_execute import request
from test_e15_fortios_webfilter import ENTRIES, device as url_device
from test_fortios_tables_registry import runtime_for  # noqa: F401

from netops_admin import plugin_host
from netops_admin import access, admin_accounts, cli, config, engine, enrollment, execute, mcp_server
from netops_core.plugins.ft.plan import fortios
from netops_admin.errors import Rejected, SNAPSHOT_SCOPE_UNSUPPORTED
from netops_core import prompt
from netops_core.firmware_warnings import firmware_result


FIRST, SECOND = "office", "guest"
KEY = "branch-test"
TABLE = "firewall address"
FIXTURES = Path(__file__).parent / "fixtures" / "fortios_7_6_8_firewall_addresses"
MEASURED_SCOPE = FIXTURES.with_name("fortios_7_6_8_e15") / "vdom-mode-inventory.txt"
HEADER = "#config-version=FGVM64-7.6.8-FW-build3744-0:opmode=0:vdom=1"
MULTI_VDOM = "Virtual domain configuration: multiple"


class ScopedFortiOS(FakeFortiOS):
    firmware = ("7.6.8", "3744")

    def __init__(self):
        super().__init__()
        self.status_mode = MULTI_VDOM
        self.config_mode = "multi-vdom"
        self.vdom_inventory = None
        self.domains = {name: FakeFortiOS(self.hostname) for name in (FIRST, SECOND)}
        for selected in self.domains.values():
            selected.uuids = Counter(next(selected.uuids))
        mask = prompt.cleaned((FIXTURES / "mask-created.txt").read_text(), "fortios")
        node, = fortios.parse_snapshot(mask).section(TABLE).entries.values()
        self.domains[SECOND].addresses[KEY] = fortios._shown_attributes(node, requests=plugin_host.host().request)
        self.reads = []

    def scope_query(self, domain, scope, check, command):
        self._fire()
        self.reads.append((domain, scope, check, command))
        if command == "get system status":
            assert scope is None
            return super().query(command).replace("FortiGate-60F", "FortiGate-VM64") + self.status_mode + "\n"
        if scope == "global":
            if command == "get system console":
                return "output : standard\n"
            if command == "show full-configuration system global":
                mode = f"set vdom-mode {self.config_mode}\n" if self.config_mode else ""
                return f'config system global\nset hostname "{self.hostname}"\n{mode}end\n'
            if command == "show full-configuration system vdom-property":
                if self.vdom_inventory is not None:
                    return self.vdom_inventory
                return "config system vdom-property\n" + "".join(f'edit "{name}"\nnext\n' for name in self.domains) + "end\n"
            if command == "show system admin":
                return ('config system admin\nedit "netops-rw"\nset accprofile "super_admin"\n'
                        'set trusthost1 192.0.2.0 255.255.255.0\nnext\nend\n')
            if command in ("show system interface", "show system accprofile"):
                return command.replace("show ", "config ") + "\nend\n"
            kind = command.removeprefix("show system automation-")
            if kind in ("action", "trigger", "stitch"):
                table = {"action": self.actions, "trigger": self.triggers, "stitch": self.stitches}[kind]
                return f"config system automation-{kind}\n" + "".join(
                    self.query(command + " " + key).split("\n", 1)[1].removesuffix("end\n") for key in table
                ) + "end\n"
            answer = self.query(command)
            if command.startswith("show system automation-") and answer == "entry is not found in table\n":
                # FortiGate-60F 7.6.8 build3744 returns this text in config global.
                return "entry is not found in global table\n"
            return answer
        assert scope == "vdom" and domain in self.domains
        selected = self.domains[domain]
        if command == "show":
            return "config firewall address" + selected.snapshot().split("config firewall address", 1)[1]
        return selected.check_query(command)

    def scope_apply(self, domain, scope, lines, spec):
        if scope == "global":
            assert lines[0].startswith("config system automation-")
            return self.apply(lines, spec)
        assert scope == "vdom" and domain in self.domains
        return self.domains[domain].apply(lines, spec)

    def _run(self, lines, automatic=False):
        if automatic:
            assert lines[0] == "config vdom" and lines[-1] == "end"
            domain = fortios.l1_fortios.tokenize(lines[1])[1]
            return self.domains[domain]._run(lines[2:-1], automatic=True)
        return super()._run(lines)


@pytest.fixture
def scoped(tmp_path, runtime_for):
    runtime = runtime_for(tmp_path, ScopedFortiOS())
    device = runtime.config.devices["lab"]
    device = replace(device, vdom=FIRST, opt_in=(*device.opt_in, ENTRIES))
    runtime.config = replace(runtime.config, devices={"lab": device})
    runtime.access_factory = execute._keyed(access.DeviceAccess, runtime.store)
    with access.operation(runtime.access_factory(device)) as held:
        text = held.snapshot()
        accounts = admin_accounts.observe(runtime, execute._adapter("fortios"), held, device, text)
    firmware = fortios.load(text, device.firmware, vdom=FIRST, requests=plugin_host.host().request).firmware
    runtime.store.save_enrollment("lab", {"protocol": enrollment.PROTOCOL,
                                         "binding": enrollment.binding(device, accounts, firmware, runtime.config),
                                         "firmware": firmware, "change_id": "0" * 32})
    return runtime


def create():
    return request(table=TABLE, key=KEY, op="create", changes={"subnet": "192.0.2.90/32"})


def test_vdom_snapshot_observes_version_from_its_existing_status_read(scoped):
    device = scoped.config.devices["lab"]
    with firmware_result() as finish, access.operation(scoped.access_factory(device)) as held:
        held.snapshot()
        assert finish({}) == {}
    current = scoped.lab.device
    current.firmware = ("7.6.9", "3744")
    scoped.lab.store(current)
    with firmware_result() as finish, access.operation(scoped.access_factory(device)) as held:
        held.snapshot()
        [warning] = finish({})["warnings"]
        assert (warning["code"], warning["device_version"]) == ("firmware_untested", "7.6.9 build3744")


def test_create_and_undo_stay_in_the_approved_domain(scoped):
    other = scoped.lab.device.domains[SECOND].addresses.copy()
    preview = execute.preview(scoped, "lab", create())
    assert preview["result"] == "ready", preview
    assert preview["vdom"] == FIRST
    assert preview["firmware_support"]["status"] == "untested"
    assert preview["commands"][:2] == ["config vdom", f'edit "{FIRST}"']
    with pytest.raises(Rejected, match="requires the approved preview"):
        execute.apply(scoped, "lab", create())
    result = execute.apply(scoped, "lab", create(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    assert KEY in scoped.lab.device.domains[FIRST].addresses
    assert scoped.lab.device.domains[SECOND].addresses == other

    changed = scoped.config
    scoped.config = replace(changed, devices={"lab": replace(changed.devices["lab"], vdom=SECOND)})
    denied = execute.preview_undo(scoped, result["change_id"], "undo")
    assert denied["reason_codes"] == ["fortios_vdom_scope"], denied
    scoped.config = changed

    back = execute.preview_undo(scoped, result["change_id"], "undo")
    assert back["result"] == "ready", back
    undone = execute.undo(scoped, result["change_id"], "undo")
    assert undone["result"] == "confirmed", undone
    current = scoped.lab.device
    assert KEY not in current.domains[FIRST].addresses
    assert current.domains[SECOND].addresses == other
    assert not current.actions and not current.triggers and not current.stitches
    assert all(domain == FIRST for domain, scope, check, _cmd in current.reads if check and scope == "vdom")
    assert any(domain == FIRST and check for domain, _, check, _ in current.reads)


def test_timed_inverse_returns_only_the_approved_domain(scoped):
    current = scoped.lab.device
    other = current.domains[SECOND].addresses.copy()
    current.domains[FIRST].drop_comment = True
    scoped.lab.store(current)
    change = request(table=TABLE, key=KEY, op="create",
                     changes={"subnet": "192.0.2.90/32", "comment": "must be read back"})
    preview = execute.preview(scoped, "lab", change)
    assert preview["result"] == "ready", preview
    result = execute.apply(scoped, "lab", change, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "reverted", result
    current = scoped.lab.device
    assert KEY not in current.domains[FIRST].addresses
    assert current.domains[SECOND].addresses == other


@pytest.mark.parametrize("mode", [
    "Virtual domain configuration: disable",
    "Virtual domain configuration: split-task",
    "Virtual domain configuration: unexpected",
    MULTI_VDOM + "\n" + MULTI_VDOM,
    "",
])
def test_other_modes_are_refused_before_any_mutation(scoped, mode):
    current = scoped.lab.device
    current.status_mode = mode
    scoped.lab.store(current)
    preview = execute.preview(scoped, "lab", create())
    assert preview["reason_codes"] == ["fortios_vdom_scope"], preview
    assert not scoped.lab.device.applied_blocks


def test_unlisted_vdom_and_ambiguous_table_are_refused(scoped):
    with pytest.raises(Rejected) as caught:
        execute.preview(scoped, "lab", request(table="system dns", key="-", changes={"primary": "192.0.2.2"}))
    assert caught.value.reason_codes == ["fortios_vdom_scope"]
    current = scoped.lab.device
    del current.domains[FIRST]
    scoped.lab.store(current)
    preview = execute.preview(scoped, "lab", create())
    assert preview["reason_codes"] == ["fortios_vdom_scope"], preview
    assert not scoped.lab.device.applied_blocks


def test_firmware_requiring_rest_is_refused_without_a_scoped_inverse(scoped):
    current = scoped.lab.device
    current.firmware = ("8.0.2", "0251")
    # This firmware reports the mode in status and omits vdom-mode from the global export.
    current.config_mode = ""
    scoped.lab.store(current)
    preview = execute.preview(scoped, "lab", create())
    assert preview["reason_codes"] == ["safeguard_no_rest_inverse"], preview
    assert not scoped.lab.device.applied_blocks


def test_conflicting_global_mode_is_refused(scoped):
    current = scoped.lab.device
    current.config_mode = "no-vdom"
    scoped.lab.store(current)
    preview = execute.preview(scoped, "lab", create())
    assert preview["reason_codes"] == ["fortios_vdom_scope"], preview
    assert not scoped.lab.device.applied_blocks


@pytest.mark.parametrize(("url", "expected"), [
    ("new.example.org", ["915:2"]),
    ("unrelated.invalid", []),
])
def test_url_create_preview_reads_the_selected_vdom(scoped, monkeypatch, url, expected):
    current = scoped.lab.device
    current.status_mode, _, current.vdom_inventory = MEASURED_SCOPE.read_text().partition("\n\n")
    current.config_mode = ""  # the 7.6.8 export in the live VDOM qualification omitted vdom-mode
    current.domains[FIRST] = url_device()
    current.domains[FIRST].uuids = Counter(next(current.domains[FIRST].uuids))
    scoped.lab.store(current)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", scoped.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: scoped)

    preview = mcp_server.admin_preview(
        device="lab", table=ENTRIES, op="create", key="915:4", reason="Filter test URL",
        user_request="Create a URL filter entry", request_id="scoped-url-create",
        changes={"url": url, "type": "simple", "action": "block"})
    assert preview["result"] == "ready", preview
    assert preview["vdom"] == FIRST
    # the simulated system global does not show cfg-save, which the preview reports beside the URL filter entries
    assert [item["earlier_entry"] for item in preview["warnings"]
            if item["code"] == "fortios_webfilter_shadowed"] == expected


def test_profile_batch_refused_before_any_vdom_read(scoped, monkeypatch):
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", scoped.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: scoped)
    before = scoped.lab.device.reads
    result = mcp_server.admin_preview(
        device="lab", table="batch", op="update", key="batch", reason="Batch of firewall addresses",
        user_request="Create several firewall addresses", request_id="scoped-profile-batch",
        changes=[{"table": TABLE, "key": name, "op": "create", "changes": {"subnet": "192.0.2.90/32"}}
                 for name in (KEY, "second-address")])
    assert result["reason_codes"] == ["fortios_vdom_scope"], result
    assert "single profile request" in " ".join(result["reasons"])
    assert scoped.lab.device.reads == before


def test_a_wrapped_snapshot_requires_explicit_vdom_and_excludes_other_domains(tmp_path, capsys):
    body = 'config firewall address\n edit "all"\n next\nend\n'
    other = body.replace('"all"', f'"{KEY}"')
    snapshot = (HEADER + '\nconfig global\nconfig system global\nset vdom-mode multi-vdom\nend\nend\n'
                f'config vdom\nedit "{FIRST}"\n{body}next\nedit "{SECOND}"\n{other}next\nend\n')
    with pytest.raises(plugin_api.SnapshotRejected) as caught:
        fortios.load(snapshot, None, requests=plugin_host.host().request)
    assert caught.value.category == SNAPSHOT_SCOPE_UNSUPPORTED
    assert KEY not in fortios.load(snapshot, None, vdom=FIRST, requests=plugin_host.host().request).entries(TABLE)
    assert KEY in fortios.load(snapshot, None, vdom=SECOND, requests=plugin_host.host().request).entries(TABLE)
    plan = engine.build_plan("fortios", snapshot.encode(), create(), vdom=FIRST)
    assert engine.verify(plan, snapshot.encode(), "before", offline=True)["result"] == "match"
    registered = request(table="firewall address6", key=KEY, op="create", changes={"ip6": "2001:db8:20::/64"})
    assert engine.build_plan("fortios", snapshot.encode(), registered, vdom=FIRST)["vdom"] == FIRST

    snapshot_path, request_path = tmp_path / "device.conf", tmp_path / "request.json"
    snapshot_path.write_text(snapshot)
    request_path.write_bytes(request_bytes(table=TABLE, key=KEY, op="create", changes={"subnet": "192.0.2.90/32"}))
    assert cli.main(["plan", "--platform", "fortios", "--snapshot", str(snapshot_path),
                     "--request", str(request_path), "--vdom", FIRST]) == 0
    assert json.loads(capsys.readouterr().out)["vdom"] == FIRST


def test_device_configuration_requires_a_safe_explicit_domain():
    fields = {"platform": "fortios", "address": "192.0.2.1", "vault": "/vault.json", "credential": "rw",
              "check_credential": "ro", "host_key_fingerprint": "SHA256:" + "A" * 43}
    assert config._device("gateway", {**fields, "vdom": "root"}).vdom == "root"
    for domain in (None, "", "a\nend", 'quoted"name'):
        with pytest.raises(Rejected, match="vdom must name"):
            config._device("gateway", {**fields, "vdom": domain})
    with pytest.raises(Rejected, match="vdom must name"):
        config._device("gateway", {**fields, "platform": "exos", "vdom": FIRST, "firmware": "1", "accounts": ["rw"]})


def test_access_refuses_writes_without_the_approved_vdom_or_safeguard_context(scoped):
    device = scoped.config.devices["lab"]
    with access.operation(scoped.access_factory(device)) as held:
        spec = execute._adapter("fortios").prompt_spec(scoped.lab.device.hostname)
        for commands in (
            ["config vdom", f'edit "{SECOND}"', "config firewall address", "delete branch-test", "end", "end"],
            ["config global", "config system global", "set vdom-mode split-vdom", "end", "end"],
            ["config vdom", f'edit "{FIRST}"', "config firewall address", "config  global", "end", "end", "end"],
        ):
            with pytest.raises(Rejected) as caught:
                held.apply(commands, spec)
            assert caught.value.reason_codes == ["fortios_vdom_scope"]
    assert not scoped.lab.device.applied_blocks


@pytest.mark.parametrize("operation", ["query", "apply"])
def test_scoped_callback_refusal_crosses_the_plugin_boundary(scoped, monkeypatch, operation):
    current = scoped.lab.device
    current.status_mode = "Virtual domain configuration: disable"
    scoped.lab.store(current)
    if operation == "query":
        adapter, entry, callback = plugin_host.exports("access")._target, "query_read", "_profile_read"
        args = ["show firewall address"]
    else:
        adapter, entry, callback = plugin_host.exports("apply")._target, "fortinet_apply", "_require_vdom"
        spec = execute._adapter("fortios").prompt_spec(current.hostname)
        args = [["config vdom", f'edit "{FIRST}"', "config firewall address", "end", "end"], spec]

    # Observe the real refusal at both ends of the callback, before the outer
    # access service can translate a leaked role error and hide the difference.
    role_errors, plugin_errors = [], []
    invoke = getattr(adapter, entry)

    def plugin(*args, **kwargs):
        try:
            return invoke(*args, **kwargs)
        except plugin_api.Rejected as error:
            plugin_errors.append(error)
            raise

    monkeypatch.setattr(adapter, entry, plugin)
    with access.operation(scoped.access_factory(scoped.config.devices["lab"])) as held:
        method = getattr(held, callback)

        def role(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except Rejected as error:
                role_errors.append(error)
                raise

        monkeypatch.setattr(held, callback, role)
        with pytest.raises(Rejected) as caught, plugin_host.converting():
            getattr(plugin_host.as_api(held), operation)(*args)

    assert caught.value.reason_codes == ["fortios_vdom_scope"]
    assert caught.value.reasons == ["FortiOS VDOM profiles refuse no-vdom; multi-vdom is required"]
    assert isinstance(caught.value.__cause__, plugin_api.Rejected)
    assert not scoped.lab.device.applied_blocks
    assert len(role_errors) == len(plugin_errors) == 1
    assert plugin_errors[0].__cause__ is role_errors[0]
