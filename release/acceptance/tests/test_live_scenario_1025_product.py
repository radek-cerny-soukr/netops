"""Every Gateway call of the 1.0.25 live scenario, checked offline against the product code of 1.0.24 and 1.0.25.

The scenario runs each of the five groups on the transport of test_live_scenario_1025.py (the reply shapes of the
V6 live runs) with the example private input of the README, and every call it sends is recorded: ssh_read,
switch_read, config_read, history_capture, the delegated audit_collect, the Admin tools and the instance
`netops auditor collect`. live_scenario_product.py then checks each call, in a subprocess with the source of the
version on PYTHONPATH, through the real Gateway schema validation, Helper proxy, FastMCP server and engine (up to an
unreachable SSH transport), the Admin request validation and the Auditor CLI, inventory and policy validation.
Each version gets the calls the scenario sends to it: the reads on both, the Admin operations and readbacks on 1.0.25.

Inputs: the released sources of both versions. They are NETOPS_LIVE_1024_TREE and NETOPS_LIVE_1025_TREE (an unpacked
`git archive 2da7c92fb` and `git archive 022b8e78c`) or, without them, the same archives of this checkout. The product
needs its locked dependencies (fastmcp): run the test in the engine regression image, for example

    docker run --rm --network none -v "$PWD:/repo:ro" -v "$OLD:/old:ro" -v "$NEW:/new:ro" \\
      -e NETOPS_LIVE_1024_TREE=/old -e NETOPS_LIVE_1025_TREE=/new --entrypoint /testenv/bin/python \\
      <engine image> -B /repo/release/acceptance/tests/test_live_scenario_1025_product.py

Without the dependencies or without a released source ProductValidation is skipped and says why (the acceptance
leg of CI installs only release/requirements-sbom.lock and checks out no released objects); ScenarioCalls, the
recorded calls without the product, always runs. NETOPS_LIVE_PRODUCT_REPORT names a file for the matrix
group x step x call x result of both versions.
"""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD, RC = "1.0.24", "1.0.25"
RELEASED = {OLD: "2da7c92fb0a65174096f8196f31fa82d5f8fa374", RC: "022b8e78c5e12df9fd93651ff5376a087b30817f"}
TREES = {OLD: "NETOPS_LIVE_1024_TREE", RC: "NETOPS_LIVE_1025_TREE"}
SOURCES = ("src", "components/netops-core/src", "components/netops-helper/src", "components/netops-auditor/src",
           "components/netops-admin/src")
replay = runpy.run_path(str(HERE / "test_live_scenario_1025.py"), run_name="live_scenario_replay")
TARGETS, SW108, SW224 = replay["TARGETS"], replay["SW108"], replay["SW224"]
AUDIT_108E = replay["AUDIT_108E"]
# The Helper enrollment of the example input (README "Private input", task-evidence VSTUPY-doplnky): the opt-in
# queries of the reads of each role and the categories of their parameters. Fabric Engine runs in the standard
# disclosure mode, every other target in the default strict mode.
HELPER = {
    TARGETS["firewall"]: dict(platform="fortios", ssh_platform="fortios",
                              queries=["system_status", "dhcp_reservations", "physical_interfaces",
                                       "managed_switch_port_stats"],
                              read_inventory={"managed_switches": [SW108], "config_access": ["read"]},
                              helper={"fortios_output_standard_verified": True}),
    TARGETS["kit-ha"]: dict(platform="fortios", ssh_platform="fortios",
                            queries=["system_status", "physical_interfaces", "ha_status", "extender_list",
                                     "extender_firmware", "extender_modem_status", "wifi_ap_status",
                                     "managed_switch_port_stats"],
                            read_inventory={"managed_switches": [SW224]},
                            helper={"fortios_output_standard_verified": True}),
    TARGETS["adc"]: dict(platform="fortiadc", ssh_platform="fortiadc", queries=["system_status", "interface_list"],
                         read_inventory={"config_access": ["read"]}),
    TARGETS["switch-engine"]: dict(platform="exos", ssh_platform="exos", legacy_ssh="rsa-sha1",
                                   queries=["version", "switch", "ports_rx_errors", "ports_tx_errors",
                                            "vlan_summary"]),
    **{TARGETS[role]: dict(platform="fabric_engine", ssh_platform="fabric_engine", disclosure="standard",
                           queries=["version", "port_state", "vlan_summary"]) for role in ("fabric-engine", "fabric-4220")},
    TARGETS["fabric-engine-vm"]: dict(platform="fabric_engine", ssh_platform="fabric_engine", disclosure="standard",
                                      queries=["version"]),
}
# The Auditor inventory of the instance collections and the audit_intent policy of the 108E (complete uplink list).
AUDITOR = {
    TARGETS["firewall"]: dict(platform="fortios", required_sections=["system global"]),
    AUDIT_108E: dict(platform="fortiswitch", controller=TARGETS["firewall"], serial=SW108,
                     required_sections=["switch-controller managed-switch"]),
    TARGETS["adc"]: dict(platform="fortiadc", required_sections=["system interface", "load-balance real-server"]),
    TARGETS["switch-engine"]: dict(platform="exos", legacy_ssh="rsa-sha1", required_sections=["vlan"]),
}
POLICY_108E = {"audit_intent": {"fortiswitch_uplink_ports": {SW108: {"ports": ["port1"], "complete": True}}}}
GROUPS = replay["GROUPS"]
HELPER_TOOLS = ("ssh_read", "switch_read", "config_read", "history_capture")


def recorded(group, lost=False):
    """The scenario run of one group on the replay transport: its calls per version and step. With lost the reply of
    every Admin write is lost, so the scenario looks each operation up with admin_status."""
    case = replay["Case"]("run")
    case.setUp()
    try:
        case.config = replay["make_config"](case.tmp.name, group)
        case.fake = replay["Fake"](case.config)
        steps = []
        fake = case.fake
        if lost:
            fake.lost = lambda tool, args: "applied" if tool in ("admin_apply", "admin_undo") else None
        original = fake.mutate

        def mutate(version, tool, args, data):
            # The step of a call is the step the protocol was in when it was sent.
            steps.append(case.protocol_steps[-1]["step"] if case.protocol_steps else "preflight")
            return original(version, tool, args, data)
        fake.mutate = mutate
        protocol = {"steps": []}
        case.protocol_steps = protocol["steps"]
        serial = case.scenario["Serial"](clock=case.clock, sleep=case.clock.sleep)
        with open(os.devnull, "w") as sink:
            stdout, sys.stdout = sys.stdout, sink
            try:
                case.scenario["compare"](case.config, fake, protocol, serial=serial, prompt=case.prompt,
                                         collector=fake.collect, prober=case.probe, group=group)
            finally:
                sys.stdout = stdout
        calls = []
        for (version, tool, arguments), step in zip(fake.calls, steps):
            arguments = json.loads(arguments)
            if tool == "auditor collect":
                argv = case.scenario["collect_argv"](arguments["device"], arguments.get("policy"))
                arguments = {"argv": argv, **({"policy": POLICY_108E, "policy_platform": "fortiswitch"}
                                              if arguments.get("policy") else {})}
                layer = "instance"
            else:
                layer = ("helper" if tool in HELPER_TOOLS else "auditor" if tool == "audit_collect"
                         else "admin" if tool.startswith("admin_") else "unknown")
            calls.append(dict(group=group, version=version, step=step, tool=tool, layer=layer,
                              device=arguments.get("target") or (arguments.get("targets") or [None])[0]
                              or arguments.get("device"), arguments=arguments))
        return protocol, calls
    finally:
        case.tmp.cleanup()


def released_tree(directory, version):
    """The source of a release: its variable in TREES or git archive of the released commit; None if unavailable."""
    given = os.environ.get(TREES[version])
    if given:
        return Path(given) if (Path(given) / "src/netops/__init__.py").is_file() else None
    archive = Path(directory) / f"{version}.tar"
    try:
        with archive.open("wb") as stream:
            done = subprocess.run(["git", "-C", str(ROOT), "archive", RELEASED[version], "--", *SOURCES], stdout=stream,
                                  stderr=subprocess.DEVNULL, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    tree = Path(directory) / f"tree-{version}"
    tree.mkdir()
    with tarfile.open(archive) as bundle:
        bundle.extractall(tree, filter="data")
    return tree


def product_available():
    """The product imports in this interpreter (fastmcp of the locked dependencies)."""
    probe = subprocess.run([sys.executable, "-c", "import fastmcp, jsonschema, pydantic"], capture_output=True,
                           timeout=120)
    return probe.returncode == 0


def check(tree, calls, directory, version):
    spec = {"helper": HELPER, "auditor": AUDITOR,
            "calls": [dict(index=i, layer=c["layer"], device=c["device"], tool=c["tool"], arguments=c["arguments"])
                      for i, c in enumerate(calls)]}
    path, out = Path(directory) / f"spec-{version}.json", Path(directory) / f"out-{version}.json"
    path.write_text(json.dumps(spec))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(Path(tree) / part) for part in SOURCES))
    env.pop("PROBE_DEBUG", None)
    done = subprocess.run([sys.executable, "-B", str(HERE / "live_scenario_product.py"), str(path), str(out)],
                          capture_output=True, text=True, timeout=900, env=env, cwd=directory)
    if done.returncode != 0:
        raise AssertionError(f"product check {version} failed: {done.stderr[-2000:]}")
    return json.loads(out.read_text())


def verdict(call, record):
    """None when the version accepts the call, else the reason (the product refusal)."""
    if record.get("gateway") is not None:
        return "gateway " + json.dumps(record["gateway"], sort_keys=True)
    if call["layer"] == "helper":
        helper = record["helper"]
        if helper.get("isError") or helper.get("error_code") in ("invalid_params", "config_platform_not_supported",
                                                                "policy_scope"):
            return "helper " + json.dumps({k: helper[k] for k in sorted(helper) if k != "message"})
        if call["tool"] != "history_capture" and not helper.get("reached"):
            return "helper did not reach the transport " + json.dumps(helper, sort_keys=True)
    if call["layer"] == "admin" and record.get("admin") is not None:
        return "admin " + json.dumps(record["admin"], sort_keys=True)
    if call["layer"] == "instance" and record.get("auditor") is not None:
        return "auditor " + json.dumps(record["auditor"], sort_keys=True)
    if call["layer"] == "unknown":
        return "unknown tool"
    return None


_CALLS = []


def scenario_calls():
    """The calls of the five groups, recorded once per process."""
    if not _CALLS:
        for group in GROUPS:
            _CALLS.extend(recorded(group)[1])
            _CALLS.extend(c for c in recorded(group, lost=True)[1] if c["tool"] == "admin_status")
    return _CALLS


class ScenarioCalls(unittest.TestCase):
    """The recorded calls themselves, without the product (also in the acceptance leg of CI)."""

    def setUp(self):
        self.calls = scenario_calls()

    def test_every_group_sends_every_tool_of_the_scenario(self):
        tools = {(c["group"], c["tool"]) for c in self.calls}
        for group, expected in (
                ("fortios-60f", {"ssh_read", "switch_read", "audit_collect", "auditor collect", "config_read",
                                 "admin_preview", "admin_apply", "admin_undo_preview", "admin_undo", "admin_status"}),
                ("fortios-kit", {"ssh_read", "switch_read", "audit_collect", "admin_preview", "admin_apply",
                                 "admin_status"}),
                ("fortiadc", {"ssh_read", "auditor collect", "config_read", "admin_preview", "admin_apply",
                              "admin_undo_preview", "admin_undo", "admin_status"}),
                ("switch-engine", {"ssh_read", "switch_read", "history_capture", "auditor collect", "admin_preview",
                                   "admin_apply", "admin_undo_preview", "admin_undo", "admin_status"}),
                ("fabric-engine", {"ssh_read", "switch_read", "audit_collect", "admin_preview", "admin_apply",
                                   "admin_undo_preview", "admin_undo", "admin_status"})):
            with self.subTest(group=group):
                self.assertEqual({tool for g, tool in tools if g == group}, expected)
        self.assertNotIn("unknown", {c["layer"] for c in self.calls})

    def test_reads_go_to_both_versions_and_changes_only_to_the_candidate(self):
        reads = [(c["group"], c["step"], c["tool"]) for c in self.calls
                 if c["version"] == OLD and c["layer"] != "admin"]
        self.assertEqual(reads, [(g, s, t) for g, s, t, v in ((c["group"], c["step"], c["tool"], c["version"])
                                                            for c in self.calls) if v == RC
                                 and t in (*HELPER_TOOLS, "audit_collect", "auditor collect")
                                 and s.rpartition(".")[2] not in ("before", "readback", "after")])
        self.assertFalse(any(c["tool"] == "config_read" for c in self.calls if c["version"] == OLD))
        # The compared plan of the standalone FortiGate is the only Admin call of 1.0.24, and it is no write.
        self.assertEqual([(c["step"], c["tool"]) for c in self.calls if c["version"] == OLD and c["layer"] == "admin"],
                         [("firewall.plan", "admin_preview")])
        # The readbacks of Switch Engine and Fabric Engine are the VLAN table, FortiADC reads the named object.
        readbacks = {(c["group"], c["tool"], c["arguments"].get("table") or c["arguments"].get("section"))
                     for c in self.calls if c["step"].rpartition(".")[2] in ("before", "readback", "after")
                     and c["group"] in ("fortiadc", "switch-engine", "fabric-engine")}
        self.assertEqual(readbacks, {("fortiadc", "config_read", "load-balance real-server accept-rs"),
                                     ("switch-engine", "switch_read", "vlan"),
                                     ("fabric-engine", "switch_read", "vlan")})


    def test_the_saves_of_fabric_engine_are_among_the_calls(self):
        saves = [(c["step"], c["tool"], c["arguments"]["request_id"]) for c in self.calls
                 if c["arguments"].get("table") == "startup-config"]
        self.assertEqual(saves, [(f"fabric-engine.{step}{part}", tool, f"fabric-engine-0001-{step}")
                                 for step in ("save", "undo-save")
                                 for part, tool in (("-plan", "admin_preview"), ("", "admin_apply"))])


class ProductValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        if not product_available():
            raise unittest.SkipTest("product dependencies missing: run in the engine regression image")
        cls.trees = {version: released_tree(cls.directory.name, version) for version in (OLD, RC)}
        for version, tree in cls.trees.items():
            if tree is None:
                raise unittest.SkipTest(f"{version} source missing: set {TREES[version]} or provide {RELEASED[version][:9]}")
        cls.calls = scenario_calls()
        cls.results = {}
        for version, tree in cls.trees.items():
            sent = [c for c in cls.calls if c["version"] == version]
            cls.results[version] = (sent, check(tree, sent, cls.directory.name, version))

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_both_versions_are_the_named_releases_and_load_the_example_inventory(self):
        for version, (sent, result) in self.results.items():
            self.assertEqual(result["version"], version)
            inventory = next(r for r in result["calls"] if r["index"] == -1)
            self.assertEqual(inventory["inventory"], {}, version)

    def test_the_replay_answers_tool_errors_as_the_gateway_does(self):
        """gateway.with_security_modes and tools.tool_failed of both versions against the shapes of the replay."""
        error, security = replay["OBJECT_NOT_FOUND"], replay["SECURITY"]
        refusal = {"result": "rejected", "reason_codes": ["enrollment_required"]}
        code = ("import json, sys; from netops.gateway import with_security_modes as add; "
                "from netops_core.tools import tool_failed; error, refusal, modes = json.load(sys.stdin); "
                "text = lambda v: [{'type': 'text', 'text': json.dumps(v)}]; "
                "a = {'result': {'isError': True, 'content': text(error)}}; "
                "b = {'result': {'isError': False, 'content': text(refusal), 'structuredContent': refusal}}; "
                "b['result']['isError'] = tool_failed('admin', 'admin_undo_preview', b['result']); "
                "assert tool_failed('admin', 'admin_status', {'structuredContent': {'result': 'unknown-operation'}}); "
                "add(a, modes); add(b, modes); print(json.dumps([a['result'], b['result']]))")
        scenario = runpy.run_path(str(HERE.parent / "live-1.0.25" / "scenario.py"))
        for version, tree in self.trees.items():
            env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(Path(tree) / part) for part in SOURCES))
            done = subprocess.run([sys.executable, "-B", "-c", code], env=env, capture_output=True, text=True, timeout=120,
                                  input=json.dumps([error, refusal, security["security_modes"]]), cwd=self.directory.name)
            self.assertEqual(done.returncode, 0, done.stderr[-2000:])
            failed, refused = json.loads(done.stdout)
            self.assertEqual([json.loads(b["text"]) for b in failed["content"]], [error, security], version)
            self.assertEqual(scenario["tool_error"](failed), error)
            self.assertEqual((refused["isError"], len(refused["content"])), (True, 1))
            self.assertEqual(refused["structuredContent"], {**refusal, **security})
            self.assertIsNone(scenario["tool_error"](refused))

    def test_every_call_passes_the_validation_of_its_version(self):
        matrix, refused = [], []
        for version, (sent, result) in self.results.items():
            records = {r["index"]: r for r in result["calls"] if r["index"] >= 0}
            self.assertEqual(sorted(records), list(range(len(sent))), version)
            for index, call in enumerate(sent):
                reason = verdict(call, records[index])
                arguments = call["arguments"]
                detail = (arguments.get("query") or arguments.get("table") or arguments.get("section")
                          or (" ".join(arguments["argv"][2:4]) if "argv" in arguments else ""))
                matrix.append(dict(group=call["group"], version=version, step=call["step"], tool=call["tool"],
                                   detail=detail, result=reason or "accepted"))
                if reason:
                    refused.append((version, call["group"], call["step"], call["tool"], detail, reason))
        report = os.environ.get("NETOPS_LIVE_PRODUCT_REPORT")
        if report:
            Path(report).write_text(json.dumps(matrix, indent=1) + "\n")
        self.assertEqual(refused, [])


if __name__ == "__main__":
    unittest.main()
