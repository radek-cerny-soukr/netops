"""Cold Auditor startup with native Cisco bindings."""

from contextlib import redirect_stderr, redirect_stdout
import inspect
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

import pytest


HERE = Path(__file__).resolve()
COUNTS = {"cisco_ios": 23, "cisco_xe": 23, "cisco_nxos": 20}


def _start(directory, *args):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(directory), *sys.path]))
    subprocess.run([sys.executable, "-B", str(HERE), *args], cwd=directory, env=env,
                   check=True, timeout=120)


def _copy_audit(directory):
    import netops_core

    core = shutil.copytree(Path(netops_core.__file__).parent, directory / "netops_core",
                           ignore=shutil.ignore_patterns("__pycache__"))
    return core / "plugins/cs/audit"


def test_startup(tmp_path):
    _start(tmp_path)


@pytest.mark.parametrize("key", ["cisco-ios", "cisco-nxos"])
@pytest.mark.parametrize("fault", ["missing", "invalid", "unknown"])
def test_catalog_isolation(tmp_path, key, fault):
    path = _copy_audit(tmp_path) / "catalog" / (key + ".json")
    document = json.loads(path.read_bytes())
    first = document["rules"][0]
    if fault == "missing":
        path.unlink()
        error = f"rules are unavailable for {key}: catalog is missing"
    elif fault == "invalid":
        path.write_text("{")
        error = "catalog is not readable JSON"
    else:
        first["check"] = "unknown_check"
        path.write_text(json.dumps(document))
        error = f"{first['id']}: check unknown_check is not implemented"
    _start(tmp_path, key, first["id"], error)


@pytest.mark.parametrize("module, key", [("family_cisco", "cisco-ios"), ("checks_cisco_ios", "cisco-ios"),
                                         ("checks_cisco_nxos", "cisco-nxos")])
def test_missing_module(tmp_path, module, key):
    audit = _copy_audit(tmp_path)
    (audit / (module + ".py")).unlink()
    first = json.loads((audit / "catalog" / (key + ".json")).read_bytes())["rules"][0]
    _start(tmp_path, key, first["id"], f"{first['id']}: check {first['check']} is not implemented", module)


def _collection():
    from netops_auditor import plugin_host

    # The collector loads once per process and reports the missing module then.
    assert "netops_auditor.collect_exec" not in sys.modules
    with TestCase().assertLogs(plugin_host.__name__, "WARNING") as log:
        from netops_auditor import collect
    name = plugin_host.cisco_audit().__package__ + ".family_cisco"
    assert log.output == [f"WARNING:{plugin_host.__name__}:Cisco SSH collection is unavailable: "
                          f"module {name} is missing"]

    assert "netops_auditor.family_cisco" not in sys.modules
    assert collect.family_cisco is None
    assert "arista-eos" in collect.SSH_STEPS
    for key in ("cisco-ios", "cisco-nxos"):
        assert key not in collect.SSH_STEPS
        with pytest.raises(collect.CollectError) as refused:
            collect.collect_ssh("device", key, "address", 22, None, None)
        assert str(refused.value) == "platform must be one of %s, got str" % ", ".join(collect.SSH_STEPS)

    dependency = ModuleNotFoundError(name="dependency")
    with patch.object(plugin_host.cisco_audit(), "FAMILY", side_effect=dependency):
        with pytest.raises(ModuleNotFoundError) as failure:
            plugin_host.cisco_collection()
        assert failure.value is dependency


def _startup():
    from netops_auditor import plugin_host
    from netops_core import api, formats, rules
    from netops_core.platforms import MANIFEST

    view = plugin_host.registry()
    assert view is plugin_host.native_registry()
    assert {plugin.id for plugin in view.plugins} == set(api.Family)
    assert "legacy" not in inspect.getsource(plugin_host.registry)
    assert "netops_auditor.legacy" not in sys.modules
    from netops_auditor import disclosure, engine

    tree = formats.parse("line vty 0 0\n transport input telnet\n")
    context = rules.AuditContext(intent=dict(management_prefixes=(), trusted_dhcp_ports=(),
                                             dhcp_snooping_vlans=(), syslog_severity="info"))
    for system, count in COUNTS.items():
        key = MANIFEST[system].auditor
        catalog = engine.load_catalog(key)
        names = [op.name for op in view.operations if op.os == system]
        assert len(names) == count
        assert names == ["disclosure", *(rule.id for rule in catalog)]
        request = api.AuditDisclosure({}, "state", "sample")
        assert plugin_host.plugin_call("disclosure", system, request) == disclosure.project_value(key, {}, "state", "sample")
        for rule in catalog:
            check = engine.rule_engine().checks[rule.check]
            assert callable(check.function)
            result = plugin_host.plugin_call(rule.id, system, api.RuleRequest(tree, context))
            assert list(result) == list(check.function(tree, context))


def _run(key, rule_id):
    from netops_auditor import cli

    config = HERE.parent / "fixtures/rules" / rule_id / "positive.conf"
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["run", "--platform", key, "--tenant", "example", "--device", "example",
                       "--config", str(config), "--json"])
    return rc, out.getvalue(), err.getvalue()


def _broken(key, rule_id, error, module=None):
    if module == "family_cisco":
        _collection()
    from netops_auditor import cli, collect, engine, plugin_host
    from netops_core.api import CapabilityKind
    from netops_core.platforms import MANIFEST

    assert ("cisco-ios" in collect.SSH_STEPS) == ("cisco-nxos" in collect.SSH_STEPS) == (module != "family_cisco")
    view = plugin_host.registry()
    assert engine.available_platforms() == tuple(name for name in engine.PLATFORMS if name != key)
    with pytest.raises(engine.CatalogError) as strict:
        engine.available_platforms(require_all=True)
    assert str(strict.value) == error
    for system, spec in MANIFEST.items():
        ops = {op.name: caps[0].kind for op, caps in view.operations.items() if op.os == system}
        if spec.auditor != key:
            registered = {name for name, kind in ops.items() if kind == CapabilityKind.RULE and name != "rule_engine"}
            assert registered == {rule.id for rule in engine.load_catalog(spec.auditor)}
            continue
        assert ops == {"disclosure": CapabilityKind.DISCLOSURE, "load_catalog": CapabilityKind.QUERY}
        with pytest.raises(engine.CatalogError) as lookup:
            plugin_host.plugin_call("load_catalog", system)
        assert str(lookup.value) == error
        with pytest.raises(plugin_host.CollectError) as refused:
            plugin_host.plugin_call(rule_id, system)
        assert str(refused.value) == f"unsupported platform: {system!r}"

    assert _run(key, rule_id) == (2, "", f"error: catalog {key}: {error}\n")
    other, = {"cisco-ios", "cisco-nxos"} - {key}
    for name in (other, "arista-eos", "fortios"):
        rule = "fortios.crypto.strong-crypto-disabled" if name == "fortios" else name + ".mgmt.telnet-enabled"
        rc, out, err = _run(name, rule)
        assert rc in (cli.EXIT_OK, cli.EXIT_INCOMPLETE) and not err, (name, rc, err)
        assert rule in {finding["rule_id"] for finding in json.loads(out)["findings"]}


if __name__ == "__main__":
    if sys.argv[1:]:
        _broken(*sys.argv[1:])
    else:
        _startup()
