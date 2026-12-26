"""Switch Engine (EXOS) file, save and maintenance operations on recorded transports."""
import ast
import importlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

MODULES = ("exec_exos_acl", "backup_exos", "exos_maintenance", "exos_restore", "exos_save")


@pytest.mark.parametrize("name", MODULES)
def test_adapter_owner(name):
    from netops_admin import plugin_host

    with pytest.raises(ModuleNotFoundError) as missing:
        importlib.import_module("netops_admin." + name)
    assert missing.value.name == "netops_admin." + name
    assert plugin_host.xt_layer("adapter." + name).__name__.endswith(".xt.adapter." + name)


def test_no_admin_import_in_execution():
    from netops_admin import execute

    tree = ast.parse(Path(execute._adapters()["exos"].__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] != "netops_admin"
        if isinstance(node, ast.Import):
            assert all(alias.name.split(".")[0] != "netops_admin" for alias in node.names)


# The frozen branch line of the original dispatch, before switching to platform and table keys, and its count there.
ORIGINAL = "if adapter is exec_exos_acl:"
ORIGINAL_BRANCHES = 5
# The functions of the plugin that hold these branches now.
BRANCHES = [("return_extreme.py", "writes_file"), ("prepare_extreme.py", "file_access"), ("apply_extreme.py", "bind_file_plan"),
            ("recover_extreme.py", "transfers_file"), ("undo_extreme.py", "file_access")]


def comparisons(name, function):
    """The comparisons that select a policy file: by the adapter key, in recover by the table of the plan."""
    tree = ast.parse((Path(__file__).resolve().parents[2] / "src/netops_core/plugins/xt/adapter" / name).read_text(encoding="utf-8"))
    body = next(node for node in tree.body if getattr(node, "name", None) == function)
    return [node for node in ast.walk(body) if isinstance(node, ast.Compare) and isinstance(node.ops[0], ast.Eq)
            and (ast.unparse(node.comparators[0]) == "exos_acl.POLICY"
                 or ast.unparse(node.left).startswith("adapter_key") and ast.literal_eval(node.comparators[0]) == "exec_exos_acl")]


def test_file_adapter_identity():
    from netops_admin import execute, plugin_host

    current = [branch for branch in BRANCHES if len(comparisons(*branch)) == 1]
    assert current == BRANCHES and len(current) == ORIGINAL_BRANCHES
    policy, binding = (dict(platform="exos", table=table) for table in (
        plugin_host.xt_layer("plan.exos_acl").POLICY, plugin_host.xt_layer("plan.exos_acl").BINDING))
    for layer, name in (("adapter.return_extreme", "writes_file"), ("adapter.recover_extreme", "transfers_file")):
        asked = getattr(plugin_host.xt_layer(layer), name)
        assert asked(policy) and not asked(binding) and not asked(dict(policy, platform="eos"))
    node = ast.parse(ORIGINAL + " pass").body[0].test
    assert isinstance(node, ast.Compare) and ast.unparse(node) == "adapter is exec_exos_acl"
    assert execute._adapter_key("exos", plugin_host.xt_layer("plan.exos_acl").POLICY) == node.comparators[0].id
    selected = execute._adapter("exos", table=plugin_host.xt_layer("plan.exos_acl").POLICY)
    assert selected is plugin_host.xt_layer("adapter." + node.comparators[0].id)
    assert execute._adapter("exos", table=plugin_host.xt_layer("plan.exos_acl").BINDING) is execute._adapters()["exos"]


def acl_operations(path, patch):
    import test_exos_acl as acl
    from test_exos_aaa import undone
    from netops_admin import execute
    from netops_admin.request import parse_request

    device, runtime = acl.runtime_for(patch, path, "x440")
    before = device.snapshot()

    def apply(fields):
        request = parse_request(json.dumps(fields).encode())
        preview = execute.preview(runtime, "sw", request)
        assert preview["result"] == "ready"
        record = execute.apply(runtime, "sw", request, expected_plan_sha256=preview["plan_sha256"])
        assert record["result"] == "confirmed"
        return record

    created = apply(acl.file_request("create", {acl.exos_acl.CONTENT: acl.POLICY}))
    assert device.files == {acl.NAME + ".pol": acl.POLICY.encode()}
    assert not device.applied_blocks
    attached = apply(acl.attachment())
    assert device.binding == acl.NAME and device.saves == 1
    detached, _ = undone(runtime, attached)
    removed, _ = undone(runtime, created)
    assert detached["result"] == removed["result"] == "confirmed"
    assert device.snapshot() == before and not device.files and device.saves == 2
    assert [verb for verb in device.transfers if verb != "get"] == ["put", "rename", "rm"]
    for change in (attached, detached):
        assert change["plan"][execute.EXOS_SAVE_MODE] == "startup-config"
        steps = [step["step"] for step in change["steps"]]
        assert steps.index("change_applied") < steps.index("configuration_saved")
    assert device.applied_blocks.count([("ask", "save configuration", b"(y/N)"), "y"]) == 2
    assert device.applied_blocks[-1] == [("ask", "save configuration", b"(y/N)"), "y"]
    assert attached["plan"]["commands"] == [f"configure access-list {acl.NAME} vlan {acl.VLAN} ingress"]
    assert detached["plan"]["commands"] == [f"unconfigure access-list vlan {acl.VLAN} ingress"]


def archive_operations(path, patch):
    from contextlib import redirect_stdout
    from io import StringIO
    import os
    import secrets

    from fake_exos_maintenance import FakeExosBoot, saved_xml
    from test_exos_maintenance import audit, make_runtime
    import test_exos_acl as acl
    from netops_admin import cli, config
    from netops_core import hostkey
    from netops_core.plugins.xt.adapter import sftp_exos

    switch = FakeExosBoot()
    runtime = make_runtime(path, switch)
    patch.setattr(config, "load_config", lambda _: runtime.config)
    patch.setattr(cli, "build_runtime", lambda *args, **kwargs: runtime)
    patch.setattr(hostkey, "scan", lambda *args, **kwargs: switch._host_key())
    patch.setenv("NETOPS_BACKUP_KEY", secrets.token_hex(32))
    patch.setenv("NETOPS_BACKUP_PASSWORD", secrets.token_hex(16))
    transport, _ = acl.runtime_for(patch, path / "transfer", "x440")
    transport.files["primary.cfg"] = saved_xml()

    def download(h, p, c, key, *args, descriptor=None, session=None):
        assert key == switch._host_key()
        result = transport.transfer(h, p, c, transport._host_key(), *args, descriptor=descriptor)
        if descriptor is not None:
            # SFTP opens /proc/self/fd/N separately and leaves the caller's offset at zero.
            os.lseek(descriptor, 0, os.SEEK_SET)
        return result

    patch.setattr(sftp_exos, "_exos_batch", download)

    def call(*args, expected=0):
        with redirect_stdout(StringIO()) as output:
            rc = cli.main(list(args))
        assert rc == expected, (rc, json.loads(output.getvalue()).get("reason_codes"))
        return json.loads(output.getvalue())

    directory = path / "private"
    directory.mkdir(mode=0o700)
    backup = ["backup-exos", "--host", "192.0.2.2", "--login", "operator", "--ssh-sha256", "SHA256:" + "d" * 43,
              "--file", "primary.cfg", "--directory", str(directory), "--keep", "1"]
    preview = call(*backup)
    saved = call(*backup, "--confirm", preview["plan_sha256"])
    assert saved["result"] == "confirmed" and saved["retention_ok"]
    archive = directory / saved["artifact"]
    output = directory / "copy.cfg"
    assert call("backup-exos-unseal", "--input", str(archive), "--output", str(output))["result"] == "confirmed"
    assert output.read_bytes() == saved_xml()
    target = ["--config", "config.json", "--device", "sw"]
    restore = ["exos-restore", *target, "--file", "primary.cfg", "--backup", str(archive)]
    status = ["exos-maintenance", *target, "--action", "status"]
    with runtime.store.lock("sw"):
        for args in (restore, status):
            refused = call(*args, expected=cli.EXIT_REJECTED)
            assert refused["reasons"] == ["another operation holds the device lock"]
    assert not switch.reads and not switch.writes
    preview = call(*restore)
    assert preview["result"] == "ready" and preview["difference"]["identical"]
    assert call(*restore, "--confirm", preview["plan_sha256"])["result"] == "confirmed"
    assert call(*status)["state"]["config_selected"] == "primary.cfg"
    assert switch.writes == [["use configuration primary"]]
    assert audit(runtime) == [("restore", "started"), ("restore", "confirmed")]
    patch.setenv("NETOPS_BACKUP_KEY", secrets.token_hex(32))
    assert call(*backup, "--confirm", call(*backup)["plan_sha256"],
                expected=cli.EXIT_REJECTED)["reason_codes"] == ["backup_invalid"]
    assert list(directory.glob("*.netops-backup")) == [archive]


def running_and_save(path):
    import secrets

    from netops_admin import errors, execute
    from test_exos_aaa import stored_text, undone
    from test_exos_switch_dhcp import ServiceExos, fixture, make_runtime, request, steps

    wire = ServiceExos("exosvm", "ntp-server")
    runtime = make_runtime(path, wire)
    change = request(table=wire.table, key=wire.key, op="create", changes={})
    before = wire.snapshot()
    plan = execute.preview(runtime, "sw", change)
    applied = execute.apply(runtime, "sw", change, expected_plan_sha256=plan["plan_sha256"])
    returned, _ = undone(runtime, applied)
    for result, command in ((applied, wire.add), (returned, wire.remove)):
        assert result["result"] == "confirmed" and result["plan"]["commands"] == [command]
        assert result["plan"][execute.EXOS_SAVE_MODE] == "running-configuration-only"
        assert "running_configuration_only" in steps(result) and "configuration_saved" not in steps(result)
    assert not wire.saves and wire.snapshot() == before

    value = secrets.token_hex(16)
    wire.diff = fixture("exosvm", "show difference-ro", "active") + f'+configure snmp add community readonly "{value}"\n'
    save = request(table="startup-config", key="startup-config", op="save", changes={}, request_id="save-pending")
    preview = execute.preview(runtime, "sw", save)
    assert preview["result"] == "ready" and preview["commands"] == ["save configuration"]
    diff = preview["predicted"]["before"]["diff"]
    assert any(line.startswith("+ configure snmp add community readonly ") and "<REDACTED>" in line for line in diff)
    wire.check_diff = 254, "This user does not have permissions for this command."
    with pytest.raises(errors.Rejected) as refused:
        execute.apply(runtime, "sw", save, expected_plan_sha256=preview["plan_sha256"])
    assert refused.value.reason_codes == ["exos_save_check_denied"]
    assert not wire.saves and runtime.store.rejections_since(0) == 1
    if value in json.dumps(preview) or value in stored_text(path):
        raise AssertionError("unmasked save diff")


@pytest.mark.parametrize("case", ["acl", "archive", "running"])
def test_admin_operations(tmp_path, case):
    subprocess.run([sys.executable, "-B", __file__, case, str(tmp_path)], check=True)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "netops-admin/tests"))
    from netops_admin import gate

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    with pytest.MonkeyPatch.context() as patch:
        path = Path(sys.argv[2])
        if sys.argv[1] == "running":
            running_and_save(path)
        elif sys.argv[1] == "acl":
            acl_operations(path, patch)
        else:
            archive_operations(path, patch)
