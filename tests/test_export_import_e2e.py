"""Offline transfers between independent volumes, then real TLS and role workers."""
import base64
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import time
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

import test_import as harness
from test_export_format import FIXTURES, GOLDEN, GOLDEN_VERSION, KEY, example
from netops import __version__, access_tokens, export_format, files, import_state, init, state_key, state_seal
from netops_admin.config import load_config
from netops_auditor.findings import Finding
from netops_auditor.store import Store
from netops_core import platforms


def gateway_tokens(env):
    return {scope: harness.command(env, "token", "show", "--scope", scope).decode().strip()
            for scope in ("owner", "read")}


class EnvelopeTests(harness.ImportHarness):
    def test_import_1_0_23(self):
        data = (FIXTURES / "netops-1.0.23.netops-export").read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(digest, "e9de67ec5feaa842cbeccf15748d2fb06ba0281cab7281f36c6d32d04703732b")
        self.original = KEY
        header, self.payload = export_format.open_export(data, self.original)
        self.assertEqual(header["product_version"], "1.0.23")
        arguments = ("import", "--source-key", str(FIXTURES / "test-source-state.key"))
        harness.command(self.env, *arguments, "--check", data=data)
        for directory in (self.state, self.keys, self.runtime):
            self.assertFalse(list(directory.iterdir()))

        output = harness.command(self.env, *arguments, data=data)
        self.assertIn(digest.encode(), output)
        self.assertIn(b"edge (fortios): netops admin enroll --device edge --probe", output)
        settings = json.loads((self.state / "gateway/config.json").read_bytes())
        self.assertEqual(settings["product_version"], __version__)
        self.assertEqual(settings["audit"]["mode"], "local")
        self.assertEqual(settings["audit"], self.payload["gateway"]["settings"]["audit"])
        self.assertTrue(state_key.master() != self.original)
        self.verify_import()

    def test_import_1_0_23_inventory_aliases(self):
        from netops_core import inventory

        data = (FIXTURES / "aliases-1.0.23.netops-export").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "5a5111683298031b1e36052c385b55c1505f8a90061efb92cb8c0e19d68ca4b7")
        self.original = KEY
        header, self.payload = export_format.open_export(data, KEY)
        self.assertEqual(header["product_version"], "1.0.23")
        aliases = {"fortinet": "fortios", "extreme_exos": "exos", "extreme_switch_engine": "exos",
                   "extreme_fabric_engine": "fabric_engine", "fabric engine": "fabric_engine",
                   "voss": "fabric_engine", "vsp": "fabric_engine"}
        devices = self.payload["helper"]["inventory"]["devices"]
        self.assertEqual([d["platform"] for d in devices[1:]], list(aliases))
        # Every alias of the one table (platforms.ALIASES), the Switch Engine and Fabric Engine ones included.
        self.assertEqual(sorted(aliases), sorted(platforms.ALIASES))
        self.assertTrue(all(platforms.ALIASES[alias] == os for alias, os in aliases.items()))
        targets = {d["name"]: aliases[d["platform"]] for d in devices[1:]}

        # Force failure after all roles were staged, then retry on the same volume.
        def fail_commit(path, *args, **kwargs):
            if path == self.state / "gateway/config.json":
                raise OSError("commit failed")
            return files.write_private(path, *args, **kwargs)

        with patch.object(import_state, "write_private", fail_commit):
            with self.assertRaisesRegex(import_state.ImportRefused, "commit failed"):
                import_state.apply_payload(self.payload)
        for directory in (self.keys, self.state):
            self.assertFalse(list(directory.iterdir()))
        self.assertFalse(any(p.is_file() for p in self.runtime.rglob("*")))

        output = harness.command(self.env, "import", "--source-key", str(FIXTURES / "test-source-state.key"), data=data)
        self.assertIn(b"edge (fortios): netops admin enroll --device edge --probe", output)
        # 1.0.23 exports changed no profile fingerprint that this release declares.
        self.assertNotIn(b"changed their fingerprint", output)
        path = self.state / "helper/inventory.json"
        # Both the inventory file and subsequent reads expose canonical IDs after import.
        self.assertEqual({d["name"]: d["platform"] for d in json.loads(path.read_bytes())["devices"][1:]}, targets)
        self.assertEqual({d.name: d.platform for d in inventory.load(path)[1:]}, targets)
        self.as_role("helper", self.helper_targets, targets)
        self.assertTrue(state_key.master() != KEY)
        self.verify_import()

    def helper_targets(self, expected):
        from netops_helper import proxy
        with patch.object(proxy, "INVENTORY", self.state / "helper/inventory.json"):
            bridge = harness.worker.HelperBridge().proxy
            self.assertEqual({name: bridge._target(name)[0].platform for name in expected}, expected)

    def xt_payload(self):
        """The template state as a 1.0.24 Helper, Auditor and Admin with Extreme targets would export it."""
        payload = copy.deepcopy(self.payload)
        helper = payload["helper"]["inventory"]["devices"]
        template = helper[0]
        aliases = sorted(alias for alias, os in platforms.ALIASES.items() if os in ("exos", "fabric_engine"))
        for index, alias in enumerate(aliases):
            address = f"192.0.2.{20 + index}"
            section = dict(template["helper"], ssh_platform=None, enabled_queries=[],
                           egress=dict(template["helper"]["egress"], addresses=[address]))
            helper.append(dict(copy.deepcopy(template), name=f"xt-{index}", platform=alias, address=address,
                               helper=section))
        auditor = payload["auditor"]
        auditor["catalog"] = "fabric-engine"
        device = auditor["inventory"]["devices"][0]
        # A Fabric Engine SSH target needs its pinned host key (synthetic, generated here).
        public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        auditor["inventory"]["devices"].append(dict(copy.deepcopy(device), name="core-fe", platform="voss",
                                                    host_key=public, host_key_fingerprint=harness.host_pin(public.split()[1]),
                                                    auditor=dict(device["auditor"], required_sections=["ports"])))
        payload["admin"]["config"]["devices"]["sw"] = {
            "platform": "exos", "address": "192.0.2.2", "port": 22, "host_key_fingerprint": "SHA256:" + "A" * 43,
            "credential": "rw", "check_credential": "ro", "firmware": "33.7.1.6", "legacy_ssh": "rsa-sha1",
            "accounts": ["admin", "netops-rw"]}
        return payload, {f"xt-{index}": platforms.ALIASES[alias] for index, alias in enumerate(aliases)}

    def test_import_1_0_24_extreme_state_needs_manual_enrollment(self):
        payload, targets = self.xt_payload()
        with patch.object(export_format, "__version__", "1.0.24"):
            data = export_format.seal(payload, self.original)
        arguments = ("import", "--source-key", str(self.source_key))
        checked = harness.command(self.env, *arguments, "--check", data=data)
        for directory in (self.state, self.keys, self.runtime):
            self.assertFalse(list(directory.iterdir()))
        output = harness.command(self.env, *arguments, data=data)
        for text in (checked, output):
            lines = text.decode().splitlines()
            self.assertIn("Admin: 29 profiles changed their fingerprint since NetOps 1.0.24. An enrollment that binds "
                          "one of them is not valid; Admin refuses changes on such a device until it is enrolled "
                          "again by hand:", lines)
            changed = [line for line in lines if line.startswith("  exos-")]
            self.assertEqual(len(changed), 29)
            # edge (FortiOS) and sw (Switch Engine) both bind the exos-* profiles.
            self.assertTrue(all(line.endswith(".json (exos, Switch Engine): 2 devices") for line in changed), changed)
        self.assertIn(b"sw (exos): netops admin enroll --device sw --probe VALUE", output)
        helper = json.loads((self.state / "helper/inventory.json").read_bytes())["devices"]
        self.assertEqual({d["name"]: d["platform"] for d in helper[1:]}, targets)
        self.assertEqual(set(targets.values()), {"exos", "fabric_engine"})
        self.as_role("helper", self.helper_targets, targets)
        self.assertEqual(json.loads((self.state / "auditor/config.json").read_bytes())["catalog"], "fabric_engine")
        auditor = json.loads((self.state / "auditor/inventory.json").read_bytes())["devices"]
        self.assertEqual([d["platform"] for d in auditor], ["fortios", "fabric_engine"])
        self.as_role("admin", self.exos_cycle, load_config(self.state / "admin/config.json"))
        # An export of the imported instance carries the canonical IDs.
        _, again = export_format.open_export(harness.command(self.env, "export"), state_key.master())
        self.assertEqual({d["name"]: d["platform"] for d in again["helper"]["inventory"]["devices"][1:]}, targets)
        self.assertEqual(again["auditor"]["catalog"], "fabric_engine")
        self.assertEqual([d["platform"] for d in again["auditor"]["inventory"]["devices"]], ["fortios", "fabric_engine"])

    def test_export_writes_canonical_helper_ids(self):
        harness.command(self.env, "init", "--audit", "local", "--accept-local-audit")
        template = self.payload["helper"]["inventory"]["devices"][0]
        device = dict(copy.deepcopy(template), name="switch", platform="extreme_exos",
                      helper=dict(template["helper"], ssh_platform=None, enabled_queries=[]))
        document = {"inventory": {"version": 2, "devices": [device]}, "vault": self.payload["helper"]["vault"]}
        harness.command(self.env, "configure", "helper", data=json.dumps(document).encode())
        self.assertEqual(json.loads((self.state / "helper/inventory.json").read_bytes())["devices"][0]["platform"],
                         "extreme_exos")
        _, payload = export_format.open_export(harness.command(self.env, "export"), state_key.master())
        self.assertEqual([d["platform"] for d in payload["helper"]["inventory"]["devices"]], ["exos"])

    def test_export_writes_canonical_auditor_ids(self):
        harness.command(self.env, "init", "--audit", "local", "--accept-local-audit")
        payload, _ = self.xt_payload()
        auditor = payload["auditor"]
        # Only the Fabric Engine target has a pinned public key for delegation.
        inventory = dict(auditor["inventory"], devices=[auditor["inventory"]["devices"][-1]])
        profile = {"inventory": inventory, "vault": auditor["vault"]}
        document = dict(profile, tenant=auditor["tenant"], catalog=auditor["catalog"])
        harness.command(self.env, "configure", "auditor", data=json.dumps(document).encode())
        delegation = {"profiles": {"example": profile},
                      "callers": {"reader": {"profile": "example", "collect": False, "token": secrets.token_urlsafe(48)}}}
        harness.command(self.env, "configure", "auditor-delegation", data=json.dumps(delegation).encode())

        _, exported = export_format.open_export(harness.command(self.env, "export"), state_key.master())
        result = exported["auditor"]
        for path, section in (("", result), ("delegated/example", result["delegated"]["example"])):
            with self.subTest(profile=path):
                source = json.loads((self.state / "auditor" / path / "inventory.json").read_bytes())
                self.assertEqual(source["devices"][-1]["platform"], "voss")
                self.assertEqual([d["platform"] for d in section["inventory"]["devices"]], ["fabric_engine"])
        self.assertEqual(result["catalog"], "fabric_engine")

    def exos_cycle(self, config):
        from approved_apply import approved_apply
        from fake_exos import FakeExos
        from netops_admin import enrollment, execute
        from netops_admin.errors import Rejected
        from netops_admin.request import parse_request
        device = FakeExos()
        runtime = execute.Runtime(config, lambda _: device, notifier=lambda _: "sent", sleep=device.advance,
                                  require_export=False)
        runtime.monotonic = lambda: device.uptime
        request = parse_request(json.dumps({"table": "vlan", "op": "create", "key": "guest",
                                            "changes": {"tag": 3999, "description": "guest wifi"},
                                            "reason": "add the guest VLAN", "user_request": "create a guest VLAN",
                                            "request_id": "request-xt-example"}).encode())
        # No enrollment travels with the export: the write plan is refused before any device write.
        self.assertIsNone(runtime.store.enrollment("sw"))
        with self.assertRaises(Rejected) as refused:
            approved_apply(runtime, "sw", request)
        self.assertEqual(refused.exception.reason_codes, ["enrollment_required"])
        self.assertEqual(device.applied_blocks, [])
        # The operator enrolls the device again by hand; then the same plan passes.
        self.assertEqual(enrollment.run(runtime, "sw", "3998")["enrollment"], "valid")
        record = approved_apply(runtime, "sw", request)
        self.assertEqual(record["result"], "confirmed")
        self.assertEqual(device.vlans["guest"]["tag"], "3999")

    def test_golden(self):
        header, payload = export_format.open_export(GOLDEN, KEY)
        self.assertEqual(header["product_version"], GOLDEN_VERSION)
        self.assertNotEqual(header["product_version"], __version__)
        export_format.check_payload(payload)
        self.assertTrue(payload == example())

    def test_import_example(self):
        source = FIXTURES / "test-source-state.key"
        payload = example()
        harness.command(self.env, "import", "--source-key", str(source), data=GOLDEN)
        settings = json.loads((self.state / "gateway/config.json").read_bytes())
        self.assertEqual(settings["product_version"], __version__)
        self.assertNotEqual(settings["product_version"], GOLDEN_VERSION)
        self.assertTrue(state_key.master() != KEY)
        self.assertTrue(access_tokens.matches(access_tokens.owner_record(self.state), payload["gateway"]["tokens"]["owner"]))
        sealed = (self.state / "gateway/ca.key").read_bytes()
        self.assertTrue(state_seal.is_sealed(sealed))
        with self.assertRaises(state_seal.SealError):
            state_seal.unseal(sealed, state_key.derive(KEY, state_key.STATE_PURPOSE), state_key.CA_KEY_PURPOSE)
        self.assertTrue((self.state / "gateway" / next(iter(payload["gateway"]["retired_cas"])) / "ca.key").is_file())
        self.assertTrue(harness.auditor_delegation.lookup(next(iter(payload["gateway"]["auditor_delegation"]))).collect)

    def test_newer_product_version(self):
        major, minor, patch_number = __version__.split(".")
        newer = f"{major}.{minor}.{int(patch_number) + 1}"
        with patch.object(export_format, "__version__", newer):
            data = export_format.seal(self.payload, self.original)
        result = subprocess.run([sys.executable, "-B", "-m", "netops", "import", "--source-key", str(self.source_key)],
                                input=data, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertIn((f"Import refused: the export has schema 1 from NetOps {newer}; "
                       f"NetOps {__version__} imports schema 1. Import it into NetOps {newer} or newer. "
                       "Nothing was written.").encode(), result.stderr)
        for directory in (self.state, self.keys, self.runtime):
            self.assertFalse(list(directory.iterdir()))

    def test_refused_envelopes(self):
        data = self.exported
        wrong = self.state.parent / "wrong"
        files.write_private(wrong, base64.b64encode(secrets.token_bytes(32)))
        newer = data.replace(b'"schema":1', b'"schema":2', 1)
        for key, raw, expected in (
                (self.source_key, b"invalid", b"not a NetOps export file"),
                (wrong, data, str(wrong).encode() + b" is not the state key of the instance"),
                (self.source_key, data[:-1] + bytes([data[-1] ^ 1]), b"cannot be authenticated"),
                (self.source_key, newer, b"schema 2")):
            with self.subTest(expected=expected):
                result = subprocess.run([sys.executable, "-B", "-m", "netops", "import", "--source-key", str(key)],
                                        input=raw, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertFalse(result.stdout)
                self.assertFalse(list(self.state.iterdir()))
                self.assertFalse(list(self.keys.iterdir()))

    def test_syslog_ca(self):
        harness.command(self.env, "init", "--audit", "local", "--accept-local-audit")
        pem = (self.state / "gateway/ca.pem").read_text()
        harness.command(self.env, "configure", "syslog", data=json.dumps(
            {"host": "logs.example.invalid", "ca_pem": pem}).encode())
        data = harness.command(self.env, "export")
        _, payload = export_format.open_export(data, state_key.master())
        self.assertEqual(payload["gateway"]["syslog_ca_pem"], pem)

    def enroll(self, config, interrupt=False):
        from netops_admin import enrollment, execute
        device, runtime, request = self.admin_setup(config)
        self.assertEqual(enrollment.run(runtime, "edge", "192.0.2.254/32")["enrollment"], "valid")
        if interrupt:
            def stop(fake, lines):
                fake._run(lines)
                raise KeyboardInterrupt
            device.on_apply = stop
            plan = execute.preview(runtime, "edge", request)
            with self.assertRaises(KeyboardInterrupt):
                execute.apply(runtime, "edge", request, expected_plan_sha256=plan["plan_sha256"])
            self.assertTrue(device.stitches)

    def test_unsafe_admin(self):
        from netops_admin.state import Store as Journal
        harness.command(self.env, "init", "--audit", "local", "--accept-local-audit")
        admin = self.payload["admin"]
        document = dict(config=admin["config"], vault=admin["vault"],
                        notification_topic=admin["notification"].strip().split("=")[1])
        harness.command(self.env, "configure", "admin", data=json.dumps(document).encode())
        config = load_config(self.state / "admin/config.json")

        def refused(*messages):
            result = subprocess.run([sys.executable, "-B", "-m", "netops", "export"], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            for message in messages:
                self.assertIn(message, result.stderr)

        self.as_role("admin", lambda: Journal(config.state_dir).block("edge", None, "foreign change"))
        refused(b"device edge is blocked (foreign change)")

        def clear_block():
            journal = Journal(config.state_dir)
            self.assertTrue(journal.unblock("edge", journal.blocked("edge")))

        self.as_role("admin", clear_block)
        self.as_role("admin", self.enroll, config, True)
        refused(b"change is not finished on edge", b"safeguard is armed on edge")

    def record(self, directory, source):
        # Derived from the accepted finding in the Auditor Store tests.
        finding = Finding("example", 1, "default", "edge", "item", "high", "fakt", "system global", 1)
        with Store(directory / "store.sqlite") as store:
            self.assertIsNone(store.last_run("default", "edge"))
            run = store.record_run("default", "edge", "0" * 64, "edge.conf", "fortios", [finding])
            if source:
                store.accept_baseline("default", "edge", run, "operator", "reviewed")
            else:
                self.assertEqual(store.baseline_fingerprints("default", "edge"), {finding.fingerprint()})

    def test_export_import(self):
        source = Path(self.source["NETOPS_STATE_DIR"])
        auditor = source / "auditor"
        row = dict(example()["auditor"]["suppressions"][0], device="edge", rule_id="example",
                   object_key="item", fingerprint=harness.ACCEPTANCE["fingerprint"], expires="2099-01-01T00:00:00Z")
        path = auditor / "source-waivers.json"
        files.write_private(path, json.dumps(dict(version=2, tenant="default", suppressions=[row])).encode(),
                            files.UIDS["auditor"])
        with patch.dict(os.environ, self.source), patch.object(harness.bootstrap, "STATE", source), \
                patch.object(state_key, "STATE", source), \
                patch.object(state_key, "KEY_DIRECTORY", self.source_key.parent), \
                patch.object(state_key, "RUNTIME", Path(self.source["NETOPS_RUNTIME_DIR"])):
            self.as_role("auditor", self.record, auditor, True)
            self.as_role("admin", self.enroll, load_config(source / "admin/config.json"))
        data = harness.command(dict(self.source, NETOPS_AUDITOR_SUPPRESSIONS=str(path)), "export")
        _, payload = export_format.open_export(data, self.original)
        self.assertEqual(payload["auditor"]["suppressions"], [row])
        arguments = ("import", "--source-key", str(self.source_key))
        harness.command(self.env, *arguments, "--check", data=data)
        self.assertFalse(list(self.state.iterdir()))
        self.assertFalse(list(self.keys.iterdir()))
        output = harness.command(self.env, *arguments, data=data)
        self.assertIn(hashlib.sha256(data).hexdigest().encode(), output)
        self.assertIn(b"edge (fortios): netops admin enroll --device edge --probe", output)
        self.assertTrue(state_key.master() != self.original)
        self.assertTrue((source / "helper" / init.PSEUDONYM_ROOT_FILE).read_bytes() !=
                        (self.state / "helper" / init.PSEUDONYM_ROOT_FILE).read_bytes())
        self.as_role("auditor", self.record, self.state / "auditor", False)
        self.assertTrue(gateway_tokens(self.source) == payload["gateway"]["tokens"])
        self.assertEqual((source / "gateway/ca.pem").read_text(), payload["gateway"]["ca"]["certificate_pem"])
        # A stale marker must neither be consumed nor turn a normal start into an upgrade audit.
        marker = self.state / "gateway/upgrade-pending.json"
        files.write_private(marker, json.dumps({"from": "1.0.21", "to": __version__}).encode(),
                            files.UIDS["gateway"])
        self.check_server()
        starts = [record["payload"] for path in (self.state / "gateway/audit").glob("*.jsonl")
                  for line in path.read_bytes().splitlines() if (record := json.loads(line))["direction"] == "instance_start"]
        self.assertEqual(starts, [{"version": __version__, "roles": ["helper", "auditor", "admin"]}])
        self.assertTrue(marker.exists())
        self.verify_import()

    def check_server(self):
        gateway = self.payload["gateway"]
        context = ssl.create_default_context(cadata=gateway["ca"]["certificate_pem"])
        hostname = gateway["settings"]["server_name"]

        def rpc(scope, method, **params):
            with socket.create_connection(("127.0.0.1", 8443), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=hostname) as tls:
                    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
                    headers = (f"POST /mcp HTTP/1.1\r\nHost: {hostname}:8443\r\n"
                               f"Authorization: Bearer {gateway['tokens'][scope]}\r\nContent-Type: application/json\r\n"
                               f"Accept: application/json, text/event-stream\r\nContent-Length: {len(body)}\r\n\r\n")
                    tls.sendall(headers.encode() + body)
                    with http.client.HTTPResponse(tls) as response:
                        response.begin()
                        self.assertEqual(response.status, 200)
                        result = json.load(response)["result"]
                        self.assertFalse(result.get("isError"))
                        return result

        with subprocess.Popen([sys.executable, "-B", "-m", "netops", "serve"],
                              start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
            try:
                for _ in range(120):
                    self.assertIsNone(server.poll(), "gateway exited at startup")
                    try:
                        owner = rpc("owner", "tools/list")
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.25)
                else:
                    self.fail("gateway did not start")
                reader = rpc("read", "tools/list")
                self.assertLess({t["name"] for t in reader["tools"]}, {t["name"] for t in owner["tools"]})
                scope = rpc("read", "tools/call", name="target_scope", arguments={"target": "edge"})
                self.assertIn("kernel", scope["structuredContent"]["enabled_queries"])
                listing = rpc("read", "tools/call", name="list_findings", arguments={"device": "edge"})
                self.assertEqual(listing["structuredContent"]["counts"]["suppressed"], 1)
            finally:
                # The container has no CAP_KILL. Signal only this session, as each
                # of the identities adopted by the gateway and its workers.
                for uid in (0, *files.UIDS.values()):
                    subprocess.run([sys.executable, "-B", "-c",
                                    "import os, signal, sys\n"
                                    "try: os.killpg(int(sys.argv[1]), signal.SIGTERM)\n"
                                    "except (ProcessLookupError, PermissionError): pass", str(server.pid)],
                                   user=uid, check=True)
