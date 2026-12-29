"""Start the Auditor with a damaged catalog before any registry or check is cached."""

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
from importlib.util import find_spec
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

import pytest

from netops_core.rules import CatalogError


CISCO = ("cisco-ios", "cisco-nxos")
FORTINET = ("fortios", "fortiadc", "fortiswitch")
CATALOGS = ("linux", "ruckus", "exos", "fabric-engine", "arista-eos", "juniper-junos", *FORTINET, *CISCO)
SERIAL = "S000SSSS00000002"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "rules"


def _run(platform, config, *options):
    from netops_auditor import cli

    if platform == "fortiswitch":
        options += ("--serial", SERIAL)
    if "--sarif" not in options:
        options += ("--json",)
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(["run", "--platform", platform, "--tenant", "example", "--device", "example",
                       "--config", str(config), *options])
    return rc, out.getvalue(), err.getvalue()


def _probe(broken, fault):
    from netops_auditor import cli, engine, platforms, plugin_host
    from netops_core.api import AuditDisclosure, CapabilityKind
    from netops_core.platforms import MANIFEST

    help_text = StringIO()
    with redirect_stdout(help_text), pytest.raises(SystemExit) as exit_info:
        cli.main(["--help"])
    assert exit_info.value.code == 0 and "netops-auditor" in help_text.getvalue()

    switch = Path("controller.conf")
    switch.write_text(f'config switch-controller managed-switch\n    edit "{SERIAL}"\n    next\nend\n')
    configs = {
        "cisco-ios": FIXTURES / "cisco-ios.mgmt.telnet-enabled" / "positive.conf",
        "cisco-nxos": FIXTURES / "cisco-nxos.mgmt.telnet-enabled" / "positive.conf",
        "fortios": FIXTURES / "fortios.crypto.strong-crypto-disabled" / "positive.conf",
        "fortiswitch": switch,
        "ruckus": FIXTURES / "ruckus.aaa.admin-policy-missing" / "positive.conf",
    }
    reports = {}
    for key in (*CISCO, "fortios", "fortiswitch"):
        if key == broken:
            continue
        rc, report, err = _run(key, configs[key])
        assert rc in (cli.EXIT_OK, cli.EXIT_INCOMPLETE) and not err, (key, rc, err)
        if key == "cisco-nxos":
            assert rc == cli.EXIT_OK
        reports[key] = json.loads(report)
        assert reports[key]["rule_status"]
        if key == "fortios":
            code, sarif, err = _run(key, configs[key], "--sarif")
            assert code == rc and not err, (code, err)
            reports["sarif"] = json.loads(sarif)
            assert reports["sarif"]["runs"][0]["results"]

    if not broken or broken in CISCO:
        _collect_adc()

    assert set(CATALOGS) == set(platforms.PLATFORMS)
    assert engine.available_platforms() == tuple(key for key in platforms.PLATFORMS if key != broken)
    error = OSError if fault == "directory" else engine.CatalogError
    operations = plugin_host.registry().operations
    for system, spec in MANIFEST.items():
        key = spec.auditor
        if key in CATALOGS:
            rules = () if key == broken else engine.load_catalog(key)
            names = {op.name for op in operations if op.os == system}
            assert "disclosure" in names
            registered = {op.name for op, caps in operations.items() if op.os == system
                          and caps[0].kind == CapabilityKind.RULE and op.name != "rule_engine"}
            assert registered == {r.id for r in rules}, system
            if key in CISCO:
                request = AuditDisclosure({}, "state", "sample")
                assert plugin_host.plugin_call("disclosure", system, request).text == "sample"
                if key == broken:
                    assert names == {"disclosure", "load_catalog"}
                    with pytest.raises(error) as strict:
                        plugin_host.plugin_call("load_catalog", system)
                    with pytest.raises(error) as direct:
                        engine.load_catalog(key)
                    assert str(strict.value) == str(direct.value)
                    if fault == "module":
                        assert "is not implemented" in str(strict.value)
                        assert "netops_auditor.checks_" + key.replace("-", "_") not in sys.modules

    if broken:
        with pytest.raises(error):
            engine.available_platforms(require_all=True)
        if broken in FORTINET and fault == "missing" and find_spec("fastmcp"):
            from netops_auditor import mcp_server
            with pytest.raises(mcp_server.ConfigurationError, match=f"catalog {broken}"):
                mcp_server._rules(broken)
        config = configs.get(broken, configs["cisco-nxos"])
        store = Path("audit.sqlite")
        rc, out, err = _run(broken, config, "--store", str(store))
        assert rc == 2 and not out and not store.exists()
        assert f"catalog {broken}" in err, err
    else:
        assert engine.available_platforms(require_all=True) == tuple(platforms.PLATFORMS)
    json.dump(reports, sys.stdout)


def _collect_adc():
    import fortiadc_fake as fake
    from netops_auditor import collect

    answers = {"get system status": fake.status_body(), "show full-configuration": fake.with_account(fake.export_text())}
    with pytest.MonkeyPatch.context() as patch:
        log = fake.install(Path.cwd(), patch, answers)
        snapshot, _ = collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                                         host_key=fake.PUBLIC_KEY)
    assert fake.commands(log) == list(answers)
    assert snapshot.metadata.audit_context.live


def _fortios_command(command):
    policy = json.dumps({"version": 1, "platform": "fortios", "required_rules": ["address-policy"],
                         "address_networks": ["192.0.2.0/24"]}).encode()
    if command == "import-policy":
        from netops import auditor_inputs

        with pytest.MonkeyPatch.context() as patch:
            patch.setitem(auditor_inputs.UIDS, "auditor", os.geteuid())
            args = ["import-policy", "--name", "example", "--platform", "fortios"]
            return auditor_inputs.main(Path.cwd(), args, BytesIO(policy))

    from netops_auditor import cli
    from test_scoped_fortios import TEXT, library

    lib = library()
    Path("schema.json").write_text(json.dumps(lib._document))
    Path("snapshot.conf").write_text(TEXT)
    args = ["schema-check", "--library", "schema.json", "--hardware", lib.identity[0],
            "--os-version", lib.identity[1], "--build", lib.identity[2], "--config", "snapshot.conf",
            "--tenant", "tenant", "--device", "device", "--full-snapshot", "--catalog-vdoms"]
    if command == "schema-policy":
        Path("policy.json").write_bytes(policy)
        args.extend(["--policy", "policy.json"])
    return cli.main(args)


def _process(directory, broken, fault, *commands):
    # Copy only the affected package. The installed files may be read-only.
    import netops_core

    if broken:
        package = shutil.copytree(Path(netops_core.__file__).parent, directory / netops_core.__name__,
                                  ignore=shutil.ignore_patterns("__pycache__"))
        if fault == "module":
            path = package / "plugins/cs/audit" / ("checks_" + broken.replace("-", "_") + ".py")
        elif broken == "fortios":
            path = package / "plugins/ft/audit/fortios.json"
        else:
            path, = package.glob(f"**/catalog/{broken}.json")
        path.unlink()
        if fault == "invalid":
            path.write_text("{")
        elif fault == "directory":
            path.mkdir()
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(directory), *sys.path]))
    return subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), broken, fault, *commands],
                          cwd=directory, env=env, capture_output=True, text=True, timeout=60)


def _startup(directory, broken="", fault=""):
    result = _process(directory, broken, fault)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def healthy(tmp_path_factory):
    return _startup(tmp_path_factory.mktemp("healthy"))


def test_complete_installation(healthy):
    healthy = healthy["cisco-nxos"]
    assert healthy["rules_version"].startswith("cisco-nxos:")
    assert "cisco-nxos.mgmt.telnet-enabled" in {item["rule_id"] for item in healthy["findings"]}


@pytest.mark.parametrize("catalog", CATALOGS)
@pytest.mark.parametrize("fault", ("missing", "invalid", "directory"))
def test_one_unavailable_catalog_at_startup(tmp_path, healthy, catalog, fault):
    with TemporaryDirectory(dir=tmp_path) as directory:
        omitted = {catalog, "sarif"} if catalog == "fortios" else {catalog}
        assert _startup(Path(directory), catalog, fault) == {k: v for k, v in healthy.items() if k not in omitted}


@pytest.mark.parametrize("catalog", CISCO)
def test_missing_check_module_only_disables_its_catalog(tmp_path, healthy, catalog, monkeypatch):
    assert _startup(tmp_path, catalog, "module") == {k: v for k, v in healthy.items() if k != catalog}

    from netops_auditor import plugin_host
    from netops_core import registry
    from netops_core.api import Family

    name = "audit.checks_" + catalog.replace("-", "_")
    layer = registry.layer
    dependency = ModuleNotFoundError(name="dependency")

    def broken(family, module):
        if module == name:
            raise dependency
        return layer(family, module)

    monkeypatch.setattr(registry, "layer", broken)
    with pytest.raises(ModuleNotFoundError) as failure:
        plugin_host.cisco_audit()._check_module(Family.CISCO, name)
    assert failure.value is dependency


@pytest.mark.parametrize("command", ("schema", "schema-policy", "import-policy"))
@pytest.mark.parametrize("fault", (pytest.param("", id="healthy"), "missing", "invalid", "directory"))
def test_fortios_catalog_commands(tmp_path, command, fault):
    result = _process(tmp_path, "fortios" if fault else "", fault, command)
    if fault:
        assert result.returncode == 2 and not result.stdout, result.stderr
        assert "catalog fortios" in result.stderr, result.stderr
        assert "fortios.json" not in result.stderr and str(tmp_path) not in result.stderr
        assert "Traceback" not in result.stderr and "policy" not in result.stderr.lower()
        if command == "import-policy":
            assert not list((tmp_path / "inputs").iterdir())
        elif fault == "directory":
            assert "cannot read catalog fortios: " in result.stderr
    elif command == "import-policy":
        assert result.returncode == 0 and not result.stderr, result.stderr
        assert json.loads(Path(result.stdout.strip()).read_bytes())["required_rules"] == ["address-policy"]
    else:
        assert result.returncode in (1, 3) and not result.stderr, result.stderr
        coverage = json.loads(result.stdout)["catalog_coverage"]
        assert coverage['["root","fortios.management.address-policy"]']["required"] == (command == "schema-policy")


@pytest.mark.parametrize("error", (OSError, CatalogError))
def test_rule_handler_errors_propagate(error):
    from netops_auditor import plugin_host
    from netops_core.api import RuleRequest

    class BrokenTree:
        def source(self, name):
            raise error("rule failed")

    with pytest.raises(error, match="rule failed"):
        plugin_host.plugin_call("linux.mgmt.ssh-root-login", "linux", RuleRequest(BrokenTree()))


if __name__ == "__main__":
    if len(sys.argv) == 4:
        sys.exit(_fortios_command(sys.argv[3]))
    _probe(*sys.argv[1:3])
