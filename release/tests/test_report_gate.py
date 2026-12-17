import base64
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

DOT, COLON = ".", ":"
PRIVATE_V4 = DOT.join(("10", "20", "30", "40"))
OTHER_V4 = DOT.join(("172", "16", "5", "9"))
ULA_V6 = COLON.join(("fd00", "", "7"))
PUBLIC_V6 = COLON.join(("2a00", "", "1"))
MAC_ADDRESS = COLON.join(("02", "00", "5e", "10", "20", "30"))
HOME_PATH = "/" + "home" + "/operator/bundle"
RUNNER_PATH = "/" + "home" + "/runner/.cache/grype/db"

GATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "report_gate.py")


def report(detail):
    return {"schema": "netops-acceptance-blackbox/1", "candidate_commit": "a" * 40, "candidate_image": "sha256:" + "1" * 64,
            "summary": {"PASS": 1}, "checks": [{"check": "x", "spec": "F31", "status": "PASS", "detail": detail}]}


class ReportGate(unittest.TestCase):
    def run_gate(self, files):
        with tempfile.TemporaryDirectory() as directory:
            for name, content in files.items():
                with open(os.path.join(directory, name), "w", encoding="utf-8") as stream:
                    stream.write(content if isinstance(content, str) else json.dumps(content))
            proc = subprocess.run([sys.executable, "-B", GATE, directory], capture_output=True, text=True)
        return proc.returncode, proc.stdout

    def clean(self):
        return {"acceptance-ubuntu-amd64-blackbox.json": report("https://localhost:8443/mcp answered over TLS 1.3 at 127.0.0.1; listed in netops-1.0.0-manifest.json"),
                "env.example": "NETOPS_IMAGE=ghcr.io/radek-cerny-soukr/netops@sha256:" + "1" * 64 + "\nNETOPS_BIND_IP=127.0.0.1\n",
                "netops-1.0.0-vulnerability-assessments.json": [{"reasoning": "the module is not among the loaded modules"}],
                "netops-1.0.0-linux-amd64.cdx.json": {"bomFormat": "CycloneDX", "components": [{"name": "/usr/share/zoneinfo/America/Lima", "version": "1.2.3"}]},
                "netops-1.0.0-linux-amd64-grype.json": {"matches": [], "descriptor": {"name": "grype", "db": {"status": {"path": "/tmp/grype-db/6/vulnerability.db"}}}},
                "netops-1.0.0-manifest.json": {"image": {"name": "ghcr.io/radek-cerny-soukr/netops"}}}

    def test_empty_directory_fails(self):
        rc, out = self.run_gate({})
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL no release assets in the directory", out)
        self.assertIn("report_gate=FAIL", out)
        self.assertNotIn("report_gate=PASS", out)

    def test_clean_assets_pass(self):
        rc, out = self.run_gate(self.clean())
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_grype_dhi_provider_passes(self):
        files = self.clean()
        db = files["netops-1.0.0-linux-amd64-grype.json"]["descriptor"]["db"]
        db["providers"] = {"dhi": {"captured": "2026-11-21T00:00:00Z", "input": "vulnerabilities"}}
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_grype_unknown_provider_or_provider_field_fails(self):
        for providers in ({"new-provider": {"captured": "2026-11-21T00:00:00Z", "input": "vulnerabilities"}},
                          {"dhi": {"unexpected": "value"}}):
            with self.subTest(providers=providers):
                files = self.clean()
                db = files["netops-1.0.0-linux-amd64-grype.json"]["descriptor"]["db"]
                db["providers"] = providers
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn("unexpected vendor field", out)
                self.assertIn("report_gate=FAIL", out)

    def test_grype_rapidfort_provider_passes(self):
        # Grype database v6.1.11 lists the rapidfort provider next to the others.
        files = self.clean()
        db = files["netops-1.0.0-linux-amd64-grype.json"]["descriptor"]["db"]
        db["providers"] = {"rapidfort": {"captured": "2026-12-17T00:00:00Z", "input": "vulnerabilities"}}
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_grype_database_6_1_11_match_fields_pass(self):
        # Distribution matches (searchedBy.distro) and the CVSS exploitability and impact scores of a related record.
        files = self.clean()
        scan = self.related_scan()
        match = scan["matches"][0]
        match["matchDetails"][0]["searchedBy"] = {"distro": {"type": "alpine", "version": "3.24.2"},
                                                  "namespace": "alpine:distro:alpine:3.24",
                                                  "package": {"name": "busybox", "version": "1.37.0-r32"}}
        match["relatedVulnerabilities"][0]["cvss"][0]["metrics"].update(exploitabilityScore=3.9, impactScore=3.6)
        files["netops-1.0.0-linux-amd64-grype.json"] = scan
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_grype_distro_and_score_fields_keep_exact_key_guards(self):
        for path, value in (("distro", {"unexpected": "value"}), ("metrics", {"unexpectedScore": 1.0})):
            with self.subTest(path=path):
                files = self.clean()
                scan = self.related_scan()
                match = scan["matches"][0]
                if path == "distro":
                    match["matchDetails"][0]["searchedBy"]["distro"] = value
                else:
                    match["relatedVulnerabilities"][0]["cvss"][0]["metrics"].update(value)
                files["netops-1.0.0-linux-amd64-grype.json"] = scan
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn("unexpected vendor field", out)

    def test_seven_layer_reports_in_the_signing_format_pass(self):
        files = self.clean()
        base = {"candidate_commit": "a" * 40, "candidate_image": "sha256:" + "1" * 64}
        upgrade = ("procedure-steps", "TO-version-running", "health-ready", "restore-manifest-identical", "CA-key-token-unchanged",
                   "configuration-unchanged", "role-data-unchanged", "audit-prefix", "audit-record-upgrade", "mcp-tools-list",
                   "mcp-role-responses", "token-valid-no-token-401", "connection-identical", "second-start-changes-nothing",
                   "no-token-or-password-in-logs", "rollback-FROM", "FROM-untouched-until-rollback")
        files["acceptance-upgrade-fedora-amd64.json"] = dict(base, checks=[{"check": c, "status": "PASS"} for c in upgrade])
        files["acceptance-fedora-arm64-rootless.json"] = dict(base, checks=[{"check": "selinux-enforcing", "status": "PASS"}])
        files["acceptance-rpios-arm64-rootful.json"] = dict(base, checks=[{"check": "quickstart", "status": "PASS"}])
        files["acceptance-syslog-load.json"] = dict(base, protocol_sha256="3" * 64, checks=[{"check": "p6", "status": "PASS"}])
        files["acceptance-code-review.json"] = dict(base, protocol_sha256="4" * 64, checks=[{"check": "review", "status": "PASS"}])
        files["acceptance-codex-cli-e2e.json"] = dict(base, checks=[{"check": "helper_status", "status": "NOT RUN", "detail": "no Codex tokens available"}])
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_laboratory_wording_fails(self):
        for detail in ("fresh Ubuntu VM on VMware ESXi", "original clean snapshot", "through an SSH tunnel", "Proxmox host", "Lima instance", "hypervisor KVM"):
            files = self.clean()
            files["acceptance-ubuntu-amd64-blackbox.json"] = report(detail)
            rc, out = self.run_gate(files)
            self.assertEqual(rc, 1, detail)
            self.assertIn("laboratory wording", out)

    def test_private_addresses_hosts_and_paths_fail(self):
        for detail, expected in (("server at " + PRIVATE_V4, "network address"), ("listener " + OTHER_V4, "network address"), ("host fw.example-site" + DOT + "local", "host name"),
                                 ("node fixture-node" + DOT + "lan", "host name"), ("bundle in " + HOME_PATH, "private path"), ("copied to C:\\Users\\Operator", "private path")):
            files = self.clean()
            files["acceptance-ubuntu-amd64-blackbox.json"] = report(detail)
            rc, out = self.run_gate(files)
            self.assertEqual(rc, 1, detail)
            self.assertIn(expected, out)

    def test_runner_home_in_scan_fails(self):
        files = self.clean()
        files["netops-1.0.0-linux-amd64-grype.json"] = {"matches": [], "descriptor": {"name": "grype", "db": {"status": {"path": RUNNER_PATH}}}}
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("private path", out)

    def test_lab_word_in_a_key_fails(self):
        files = self.clean()
        files["acceptance-codex-cli-e2e.json"] = dict(report("ok"), evidence={"esxi-server-binding.json": "0" * 64})
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)


    def test_ipv6_unknown_tld_and_mac_fail_without_printing_values(self):
        for detail, kind in (("listener " + ULA_V6, "network address"), ("peer " + PUBLIC_V6, "network address"), ("node fixture-host.example" + DOT + "xyz", "host name"),
                             ("box fixture-host" + DOT + "home", "host name"), ("nic " + MAC_ADDRESS, "hardware address")):
            files = self.clean()
            files["acceptance-ubuntu-amd64-blackbox.json"] = report(detail)
            rc, out = self.run_gate(files)
            self.assertEqual(rc, 1, detail)
            self.assertIn(kind, out)
            self.assertNotIn(detail.split()[-1], out)

    def test_only_loopback_registry_and_asset_names_are_allowed(self):
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report("server ::1 and 127.0.0.1 at 2026-10-15T02:20:50Z, see netops-1.0.0-manifest.json and ghcr.io")
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        for detail, kind in (("server " + DOT.join(("192", "0", "2", "10")), "network address"), ("server " + COLON.join(("2001", "db8", "", "5")), "network address"),
                             ("target node" + DOT + "example" + DOT + "invalid", "host name"), ("see sys" + DOT + "modules", "host name"),
                             ("file other-name" + DOT + "json", "host name")):
            files = self.clean()
            files["acceptance-ubuntu-amd64-blackbox.json"] = report(detail)
            rc, out = self.run_gate(files)
            self.assertEqual(rc, 1, detail)
            self.assertIn(kind, out)

    def test_links_directories_and_bad_encoding_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, content in self.clean().items():
                with open(os.path.join(directory, name), "w", encoding="utf-8") as stream:
                    stream.write(content if isinstance(content, str) else json.dumps(content))
            cases = (("symlink", lambda: os.symlink(os.path.join(directory, "acceptance-ubuntu-amd64-blackbox.json"), os.path.join(directory, "acceptance-linked.json"))),
                     ("directory", lambda: os.mkdir(os.path.join(directory, "nested"))),
                     ("utf8", lambda: pathlib.Path(directory, "acceptance-bad-utf.json").write_bytes(b"\xff\xfe")),
                     ("json", lambda: pathlib.Path(directory, "acceptance-bad-json.json").write_text("{")))
            for label, make in cases:
                make()
                proc = subprocess.run([sys.executable, "-B", GATE, directory], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 1, label)
                expected = {"symlink": "not a regular file", "directory": "not a regular file", "utf8": "invalid UTF-8", "json": "invalid JSON"}[label]
                self.assertIn(expected, proc.stdout, label)
                if label == "directory":
                    self.assertNotIn("nested", proc.stdout)
                self.assertNotIn("Traceback", proc.stderr, label)
                for leftover in ("acceptance-linked.json", "nested", "acceptance-bad-utf.json", "acceptance-bad-json.json"):
                    path = os.path.join(directory, leftover)
                    if os.path.islink(path) or os.path.isfile(path):
                        os.remove(path)
                    elif os.path.isdir(path):
                        os.rmdir(path)

    def test_vendor_exception_needs_the_vendor_schema(self):
        files = self.clean()
        files["netops-1.0.0-linux-amd64.cdx.json"] = {"note": "copied from a VM on ESXi"}
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("laboratory wording", out)


    def test_forged_vendor_files_cannot_switch_rules_off(self):
        host = "fixture-host" + DOT + "home"
        forged = {"netops-1.0.0-linux-amd64.cdx.json": {"bomFormat": "CycloneDX", "private_hostname": host},
                  "netops-1.0.0-linux-amd64-grype.json": {"matches": [], "descriptor": {"name": "grype"}, "private_hostname": host}}
        for name, content in forged.items():
            files = self.clean()
            files[name] = content
            rc, out = self.run_gate(files)
            self.assertEqual(rc, 1, name)
            self.assertIn("unexpected vendor field", out)
        files = self.clean()
        files["netops-1.0.0-linux-amd64-grype.json"] = {"matches": [], "descriptor": {"name": "grype", "db": {"status": {"path": "/" + "home" + "/operator/db"}}}}
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("private path", out)

    def test_underscore_is_not_a_code_exemption(self):
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report("router fixture_router" + DOT + "internal answered")
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("host name", out)


    def test_nested_vendor_values_are_checked(self):
        host = "fixture-host" + DOT + "home"
        cases = (("netops-1.0.0-linux-amd64.cdx.json", {"bomFormat": "CycloneDX", "components": [{"name": "pkg", "private_hostname": host}]}, "unexpected vendor field"),
                 ("netops-1.0.0-linux-amd64.cdx.json", {"bomFormat": "CycloneDX", "components": [{"name": "pkg", "description": "tested on VMware ESXi guest"}]}, "laboratory wording"),
                 ("netops-1.0.0-linux-amd64-grype.json", {"matches": [{"private_hostname": host}], "descriptor": {"name": "grype"}}, "unexpected vendor field"))
        for name, content, kind in cases:
            files = self.clean()
            files[name] = content
            rc, out = self.run_gate(files)
            self.assertEqual(rc, 1, (name, kind))
            self.assertIn(kind, out)

    def test_a_planted_file_name_cannot_allow_a_host(self):
        host = "fixture-host" + DOT + "home"
        files = self.clean()
        files[host] = ""
        files["acceptance-ubuntu-amd64-blackbox.json"] = report("peer " + host)
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("unexpected file name", out)
        self.assertIn("host name", out)
        self.assertNotIn(host, out)


    def test_json_escapes_do_not_hide_private_values(self):
        token = "gh" + "p_" + "A" * 36
        for raw in ("/h\\u006fme/operator/private", "rp\\u0069" + "5-master", "gh\\u0070_" + "A" * 36):
            files = self.clean()
            files["acceptance-ubuntu-amd64-blackbox.json"] = json.dumps(report("PLACEHOLDER")).replace("PLACEHOLDER", raw)
            rc, out = self.run_gate(files)
            self.assertEqual(rc, 1, raw)
            self.assertNotIn(token, out)

    def test_vendor_free_text_and_url_fields_are_strict(self):
        host = "fixture-host" + DOT + "home"
        cases = (("netops-1.0.0-linux-amd64.cdx.json", {"bomFormat": "CycloneDX", "components": [{"name": "pkg", "description": "see " + host}]}, "host name"),
                 ("netops-1.0.0-linux-amd64-grype.json", {"matches": [{"vulnerability": {"description": "affects " + host}}], "descriptor": {"name": "grype"}}, "host name"),
                 ("netops-1.0.0-linux-amd64-grype.json", {"matches": [{"vulnerability": {"description": "affects shutil" + DOT + "rmtree"}}], "descriptor": {"name": "grype"}}, None),
                 ("netops-1.0.0-linux-amd64-grype.json", {"matches": [{"vulnerability": {"dataSource": "see " + host}}], "descriptor": {"name": "grype"}}, "not a URL"))
        for name, content, kind in cases:
            files = self.clean()
            files[name] = content
            rc, out = self.run_gate(files)
            if kind is None:
                self.assertEqual(rc, 0, out)
            else:
                self.assertEqual(rc, 1, (name, kind))
                self.assertIn(kind, out)
                self.assertNotIn(host, out)


    def test_vendor_hosts_must_be_listed(self):
        host = "fixture-host" + DOT + "home"
        cases = ((["components", 0, "name"], host, "host name"),
                 (["components", 0, "externalReferences", 0, "url"], "https://" + host + "/docs", "host name"),
                 (["components", 0, "author"], "Fixture Owner <fixture-owner@" + host + ">", "host name"))
        for path, value, kind in cases:
            component = {"name": "pkg", "externalReferences": [{"url": "https://www.openssl.org/"}], "author": "Dev <dev@python.org>"}
            component[path[2]] = value if len(path) == 3 else [{"url": value}]
            files = self.clean()
            files["netops-1.0.0-linux-amd64.cdx.json"] = {"bomFormat": "CycloneDX", "components": [component]}
            rc, out = self.run_gate(files)
            self.assertEqual(rc, 1, path)
            self.assertIn(kind, out)
            self.assertNotIn(host, out)
        files = self.clean()
        files["netops-1.0.0-linux-amd64.cdx.json"] = {"bomFormat": "CycloneDX", "components": [{"name": "zlib.so", "externalReferences": [{"url": "https://www.openssl.org/"}], "author": "Dev <dev@python.org>"}]}
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)

    def test_alpine_runtime_package_metadata_passes_the_vendor_gate(self):
        packages = (
            ("libgcc", ("dereferenced", "org"), ("gcc", "gnu", "org")),
            ("libstdc++", ("dereferenced", "org"), ("gcc", "gnu", "org")),
            ("mpdecimal", ("pm", "me"), ("www", "bytereef", "org")),
        )
        files = self.clean()
        files["netops-1.0.0-linux-amd64.cdx.json"] = {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": name, "publisher": "Maintainer <packager@" + DOT.join(publisher) + ">",
                 "externalReferences": [{"url": "https://" + DOT.join(homepage) + "/"}]}
                for name, publisher, homepage in packages
            ],
        }
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)

    def test_escapes_in_plain_text_files_are_decoded(self):
        files = self.clean()
        files["env.example"] = files["env.example"] + "VALUE=gh\\u0070_" + "A" * 36 + "\n"
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("private marker", out)

    def test_nested_and_percent_escapes_are_decoded_in_every_value(self):
        token = "gh" + "p_" + "A" * 36
        host = "fixture-host" + DOT + "home"
        nested = "gh" + chr(92) + "u005cu0070_" + "A" * 36
        hidden_host = "fixture-host" + chr(92) + "u002ehome"
        cases = (("env.example", self.clean()["env.example"] + "VALUE=" + nested + "\n", "private marker"),
                 ("env.example", self.clean()["env.example"] + "PEER=fixture-host%2ehome\n", "host name"),
                 ("acceptance-ubuntu-amd64-blackbox.json", report(nested), "private marker"),
                 ("acceptance-ubuntu-amd64-blackbox.json", report("peer " + hidden_host), "host name"),
                 ("acceptance-ubuntu-amd64-blackbox.json", report("peer fixture-host" + chr(92) + "u005cu002ehome"), "host name"),
                 ("netops-1.0.0-linux-amd64.cdx.json", {"bomFormat": "CycloneDX", "components": [{"name": hidden_host}]}, "host name"),
                 ("netops-1.0.0-linux-amd64.cdx.json", {"bomFormat": "CycloneDX", "components": [{"name": "pkg", "externalReferences": [{"url": "https://" + hidden_host + "/docs"}]}]}, "host name"),
                 ("netops-1.0.0-linux-amd64-grype.json", {"matches": [{"vulnerability": {"description": "affects " + hidden_host}}], "descriptor": {"name": "grype"}}, "host name"))
        for name, content, kind in cases:
            with self.subTest(name=name, kind=kind):
                files = self.clean()
                files[name] = content
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn(kind, out)
                self.assertNotIn(token, out)
                self.assertNotIn(host, out)


    def test_base64_private_paths_and_markers_fail_without_printing_values(self):
        for private in (HOME_PATH, "rpi" + "5-master", "private" + "-" + "lab"):
            value = "???" + private
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                padded = encode(value.encode("utf-8")).decode("ascii")
                for hidden in (padded, padded.rstrip("=")):
                    with self.subTest(encoder=encode.__name__, padded=hidden.endswith("=")):
                        files = self.clean()
                        files["acceptance-ubuntu-amd64-blackbox.json"] = report("evidence: " + hidden)
                        rc, out = self.run_gate(files)
                        self.assertEqual(rc, 1, out)
                        self.assertIn("private", out)
                        self.assertNotIn(hidden, out)
                        self.assertNotIn(private, out)

    def test_base64_composes_with_percent_and_escape_decoding(self):
        private = HOME_PATH
        encoded = base64.b64encode(private.encode("utf-8")).decode("ascii")
        percent = "".join("%%%02X" % b for b in private.encode("utf-8"))
        escaped = "".join(chr(92) + "x%02x" % b for b in private.encode("utf-8"))
        cases = (
            "".join("%%%02X" % ord(c) for c in encoded),
            "".join(chr(92) + "x%02x" % ord(c) for c in encoded),
            base64.b64encode(percent.encode("ascii")).decode("ascii"),
            base64.urlsafe_b64encode(escaped.encode("ascii")).decode("ascii").rstrip("="),
            base64.b64encode(encoded.encode("ascii")).decode("ascii"),
        )
        for hidden in cases:
            for name in ("env.example", "acceptance-ubuntu-amd64-blackbox.json"):
                with self.subTest(name=name, hidden_length=len(hidden)):
                    files = self.clean()
                    files[name] = "VALUE=" + hidden + "\n" if name == "env.example" else report(hidden)
                    rc, out = self.run_gate(files)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("private path", out)
                    self.assertNotIn(private, out)
                    self.assertNotIn(hidden, out)

    def test_base64_vendor_values_and_json_keys_are_checked(self):
        hidden = base64.urlsafe_b64encode(("???" + HOME_PATH).encode("utf-8")).decode("ascii")
        cases = (
            ("netops-1.0.0-linux-amd64.cdx.json",
             {"bomFormat": "CycloneDX", "components": [{"name": "pkg", "description": hidden}]}),
            ("netops-1.0.0-linux-amd64-grype.json",
             {"matches": [{"vulnerability": {"description": hidden}}], "descriptor": {"name": "grype"}}),
            ("acceptance-ubuntu-amd64-blackbox.json", {hidden: "ok"}),
        )
        for name, content in cases:
            with self.subTest(name=name):
                files = self.clean()
                files[name] = content
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn("private path", out)
                self.assertNotIn(HOME_PATH, out)
                self.assertNotIn(hidden, out)

    def test_base64_benign_hashes_hex_text_and_binary_remain_allowed(self):
        values = (
            "a" * 40, "1" * 64,
            "0123456789abcdef" * 4,
            base64.b64encode(b"all checks passed").decode("ascii"),
            base64.urlsafe_b64encode(b"public release evidence").decode("ascii").rstrip("="),
            base64.b64encode(bytes((255, 254, 253, 252, 251, 250))).decode("ascii"),
            "not!a!base64!token",
        )
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report(" ".join(values))
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)


    def test_base64_utf16_and_binary_hide_no_private_values(self):
        windows = "C:" + chr(92) + "Users" + chr(92) + "operator" + chr(92) + "bundle"
        marker = "private" + "-" + "lab"
        cases = (
            (windows.encode("utf-16-le"), "private path"),
            (windows.encode("utf-16"), "private path"),
            (HOME_PATH.encode("utf-16-be"), "private path"),
            (bytes((0, 255, 254, 1)) + HOME_PATH.encode("ascii") + bytes((0, 159, 146)), "private path"),
            (bytes((128, 255)) + (" " + marker + " ").encode("ascii") + bytes((0, 192)), "private marker"),
            (marker.encode("utf-16-le"), "private marker"),
        )
        for raw, expected in cases:
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                hidden = encode(raw).decode("ascii")
                with self.subTest(raw=raw, encoder=encode.__name__):
                    files = self.clean()
                    files["acceptance-ubuntu-amd64-blackbox.json"] = report("evidence " + hidden)
                    rc, out = self.run_gate(files)
                    self.assertEqual(rc, 1, out)
                    self.assertIn(expected, out)
                    self.assertNotIn(hidden, out)
                    self.assertNotIn("operator", out)

    def test_base64_binary_digests_stay_allowed_without_spending_the_budget(self):
        digests = [hashlib.sha256(b"%d" % index).digest() for index in range(6000)]
        values = [base64.b64encode(digest).decode("ascii") for digest in digests]
        values += [base64.urlsafe_b64encode(hashlib.sha512(digest).digest()).decode("ascii").rstrip("=") for digest in digests[:2000]]
        self.assertGreater(sum(len(value) for value in values) * 3 // 4, 2 * 128 * 1024)
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report(" ".join(values))
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_base64_separate_path_and_encoded_runs_do_not_mask_each_other(self):
        private_path = "/" + "srv" + "/fixture-record"
        marker = "private" + "-" + "lab"
        hidden = base64.b64encode(marker.encode("ascii")).decode("ascii")
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report(
            "record " + private_path + " evidence " + hidden)
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("private path", out)
        self.assertIn("private marker", out)
        self.assertNotIn(private_path, out)
        self.assertNotIn(hidden, out)
        self.assertNotIn(marker, out)

        benign = base64.urlsafe_b64encode(b"all checks passed").decode("ascii").rstrip("=")
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report(
            "record /usr/share/fixture-record evidence " + benign)
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_binary_base64_nested_private_values_fail_without_echoing(self):
        marker = "private" + "-" + "lab"
        escaped = "".join("%%%02X" % byte for byte in HOME_PATH.encode("ascii"))
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            for private in (marker, HOME_PATH, escaped):
                inner = base64.b64encode(private.encode("ascii"))
                hidden = encode(bytes((255, 254, 128)) + inner + bytes((192,))).decode("ascii")
                with self.subTest(encoder=encode.__name__, private_length=len(private)):
                    files = self.clean()
                    files["acceptance-ubuntu-amd64-blackbox.json"] = report("evidence " + hidden)
                    rc, out = self.run_gate(files)
                    self.assertEqual(rc, 1, out)
                    self.assertIn("private marker" if private == marker else "private path", out)
                    self.assertNotIn(hidden, out)
                    self.assertNotIn(private, out)
                    self.assertNotIn(HOME_PATH, out)

    def test_binary_base64_nested_benign_value_passes(self):
        inner = base64.b64encode(b"all checks passed")
        hidden = base64.b64encode(bytes((255, 254, 128)) + inner + bytes((192,))).decode("ascii")
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report("evidence " + hidden)
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_binary_base64_marker_in_nested_and_mixed_layers_is_found(self):
        marker = ("private" + "-" + "lab").encode("ascii")
        for layers in ((True, True), (True, False, True), (True,) * 8):
            hidden = marker
            for binary in layers:
                raw = bytes((255, 254, 128)) + hidden + bytes((192,)) if binary else hidden
                hidden = base64.b64encode(raw)
            with self.subTest(layers=layers):
                files = self.clean()
                files["acceptance-ubuntu-amd64-blackbox.json"] = report("evidence " + hidden.decode("ascii"))
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn("private marker", out)
                self.assertNotIn(marker.decode("ascii"), out)
                self.assertNotIn(hidden.decode("ascii"), out)

    def test_binary_base64_eight_nesting_steps_stay_allowed(self):
        hidden = b"all checks passed"
        for _ in range(8):
            hidden = base64.b64encode(bytes((255, 254, 128)) + hidden + bytes((192,)))
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report("evidence " + hidden.decode("ascii"))
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_binary_base64_nested_decoding_keeps_shared_limits(self):
        hidden = b"all checks passed"
        for _ in range(9):
            hidden = base64.b64encode(bytes((255, 254, 128)) + hidden + bytes((192,)))
        oversized = []
        for index in range(9):
            inner = b"safe! text! " * 1400 + bytes((65 + index,))
            oversized.append(base64.b64encode(bytes((255, 254, 128)) + inner + bytes((192,))).decode("ascii"))
        for label, value in (("depth", hidden.decode("ascii")), ("bytes", " ".join(oversized))):
            with self.subTest(limit=label):
                files = self.clean()
                files["acceptance-ubuntu-amd64-blackbox.json"] = report("evidence " + value)
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn("unusable text encoding", out)
                self.assertNotIn(value, out)

    def docker_metadata_scan(self, architecture="amd64", source_label="https://github.com/example/image"):
        manifest = {"schemaVersion": 2,
                    "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                    "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                               "size": 1, "digest": "sha256:" + "1" * 64},
                    "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                                "size": 1, "digest": "sha256:" + "2" * 64}]}
        config = {"architecture": architecture, "os": "linux",
                  "config": {"Labels": {"org.opencontainers.image.source": source_label}},
                  "history": [{"created_by": "update ca-certificates.crt"}],
                  "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "3" * 64]}}
        encode = lambda value: base64.b64encode(json.dumps(value).encode("utf-8")).decode("ascii")
        return {"matches": [], "descriptor": {"name": "grype"},
                "source": {"target": {"manifest": encode(manifest), "config": encode(config)}}}

    def test_base64_docker_metadata_remains_allowed(self):
        for architecture in ("amd64", "arm64"):
            with self.subTest(architecture=architecture):
                files = self.clean()
                files["netops-1.0.0-linux-" + architecture + "-grype.json"] = self.docker_metadata_scan(architecture)
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 0, out)
                self.assertIn("report_gate=PASS", out)

    def test_base64_docker_metadata_keeps_private_and_original_guards(self):
        for label, expected in ((HOME_PATH, "private path"),
                                ("private" + "-" + "lab", "private marker")):
            with self.subTest(encoded=expected):
                files = self.clean()
                files["netops-1.0.0-linux-amd64-grype.json"] = self.docker_metadata_scan(source_label=label)
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn(expected, out)
                self.assertNotIn(label, out)
        for field, value, expected in (
            ("unexpected_field", "safe", "unexpected vendor field"),
            ("labels", {"org.opencontainers.image.source": "https://fixture-host.home/docs"}, "host name"),
        ):
            with self.subTest(original_field=field):
                files = self.clean()
                scan = self.docker_metadata_scan()
                scan["source"]["target"][field] = value
                files["netops-1.0.0-linux-amd64-grype.json"] = scan
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn(expected, out)

    def test_base64_nesting_beyond_shared_limit_fails_closed(self):
        hidden = HOME_PATH
        for _ in range(9):
            hidden = base64.b64encode(hidden.encode("utf-8")).decode("ascii")
        files = self.clean()
        files["acceptance-ubuntu-amd64-blackbox.json"] = report(hidden)
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("unusable text encoding", out)
        self.assertNotIn(HOME_PATH, out)
        self.assertNotIn(hidden, out)

    def test_base64_candidate_and_total_decoded_size_are_bounded(self):
        cases = (
            base64.b64encode(b"a" * (48 * 1024 + 3)).decode("ascii"),
            " ".join(base64.b64encode(b"a" * (16 * 1024 - 1) + bytes((97 + i,))).decode("ascii") for i in range(9)),
        )
        for hidden in cases:
            with self.subTest(encoded_length=len(hidden)):
                files = self.clean()
                files["acceptance-ubuntu-amd64-blackbox.json"] = report(hidden)
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn("unusable text encoding", out)
                self.assertNotIn(hidden, out)

    def large_escaped_sbom(self, suffix):
        files = self.clean()
        name = "netops-1.0.0-linux-amd64.cdx.json"
        document = files[name]
        document["components"][0]["description"] = "ok " * 225000 + "ESCAPED_SUFFIX"
        content = json.dumps(document).replace("ESCAPED_SUFFIX", suffix)
        self.assertGreater(len(content.encode("utf-8")), 650000)
        files[name] = content
        return files

    def test_large_sbom_percent_and_unicode_escapes_do_not_spend_base64_budget(self):
        for suffix in ("a%20b", r"a\u0020b"):
            with self.subTest(suffix=suffix):
                rc, out = self.run_gate(self.large_escaped_sbom(suffix))
                self.assertEqual(rc, 0, out)
                self.assertIn("report_gate=PASS", out)
                self.assertNotIn("unusable text encoding", out)

    def test_large_sbom_still_finds_private_markers_after_unescape(self):
        for suffix in ("private" + "%2dlab", "private" + r"\u002d" + "lab"):
            with self.subTest(suffix=suffix):
                rc, out = self.run_gate(self.large_escaped_sbom(suffix))
                self.assertEqual(rc, 1, out)
                self.assertIn("private marker", out)
                self.assertNotIn("private" + "-" + "lab", out)

    def test_large_escaped_sbom_keeps_base64_decoded_budget(self):
        hidden = " ".join(base64.b64encode(b"a" * (16 * 1024 - 1) + bytes((97 + i,))).decode("ascii") for i in range(9))
        rc, out = self.run_gate(self.large_escaped_sbom("a%20b " + hidden))
        self.assertEqual(rc, 1, out)
        self.assertIn("unusable text encoding", out)
        self.assertNotIn(hidden, out)

    def test_escape_nesting_beyond_the_limit_fails_closed(self):
        value = chr(92) + "u0070"
        for _ in range(12):
            value = value.replace(chr(92), chr(92) + "u005c", 1)
        for name, content in (("env.example", self.clean()["env.example"] + "VALUE=gh" + value + "_" + "A" * 36 + "\n"),
                              ("acceptance-ubuntu-amd64-blackbox.json", report("gh" + value + "_" + "A" * 36))):
            with self.subTest(name=name):
                files = self.clean()
                files[name] = content
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn("unusable text escape", out)


    def related_scan(self):
        return {"matches": [{"matchDetails": [{"searchedBy": {"language": "python"}}],
                "relatedVulnerabilities": [{
                    "id": "CVE-2026-59951", "namespace": "nvd:cpe", "severity": "Medium",
                    "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-59951",
                    "urls": ["https://github.com/advisories/GHSA-84m7-p3x7-pcfv"],
                    "description": "A stateful HTTP transport can retain connections",
                    "cvss": [{"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                              "metrics": {"baseScore": 7.5}, "source": "security-advisories@github.com",
                              "type": "Primary", "vendorMetadata": {}}],
                    "cwes": [{"cve": "CVE-2026-59951", "cwe": "CWE-400",
                              "source": "security-advisories@github.com", "type": "Primary"}],
                    "epss": [{"cve": "CVE-2026-59951", "date": "2026-10-16",
                              "epss": 0.1, "percentile": 0.2}]
                }]}], "descriptor": {"name": "grype"}}

    def test_nonempty_related_vulnerability_metadata_passes(self):
        files = self.clean()
        files["netops-1.0.0-linux-amd64-grype.json"] = self.related_scan()
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_related_vendor_fields_keep_privacy_and_exact_key_guards(self):
        host = "fixture-host" + DOT + "home"
        cases = ((None, "dataSource", "https://" + host + "/docs", "host name"),
                 (None, "urls", ["https://" + host + "/docs"], "host name"),
                 ("cvss", "source", "owner@" + host, "host name"),
                 ("cwes", "source", "owner@" + host, "host name"),
                 (None, "description", "peer " + host, "host name"),
                 (None, "description", "stored in " + HOME_PATH, "private path"),
                 (None, "description", "peer " + PRIVATE_V4, "network address"),
                 (None, "description", "peer fixture-host%2ehome", "host name"),
                 ("cvss", "vendorMetadata", {"x": "safe"}, "unexpected vendor field"),
                 (None, "namespace", "peer " + host, "host name"),
                 (None, "unexpected_vendor_key", "safe-looking text", "unexpected vendor field"))
        for section, key, value, expected in cases:
            with self.subTest(section=section, key=key, expected=expected):
                files = self.clean()
                scan = self.related_scan()
                related = scan["matches"][0]["relatedVulnerabilities"][0]
                (related if section is None else related[section][0])[key] = value
                files["netops-1.0.0-linux-amd64-grype.json"] = scan
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn(expected, out)
                self.assertNotIn(host, out)

    def advisory_scan(self):
        # Records of the 1.0.6 candidate scan (grype 0.120.1, database built 2026-11-07T06:18:48Z) whose
        # advisory hosts and dotted code names failed the gate with "host name x87".
        sqlite, vendor, research = DOT.join(("sqlite", "org")), DOT.join(("www", "vulncheck", "com")), DOT.join(("abraxaslabs", "tech"))
        records = (
            ("CVE-2026-119586", ["https://" + research + "/research/sqlite-cli-recover",
                                 "https://github.com/sqlite/sqlite/blob/version-3.54.1/src/shell.c.in#L7877-L7891",
                                 "https://" + vendor + "/advisories/sqlite-cli-through-3.54.1-command-injection-via-recover-output"],
             "SQLite command-line shell through 3.54.1 contains a command injection vulnerability in the .recover command that emits "
             "attacker-planted dot-commands stored in sqlite_schema" + DOT + "sql values verbatim.",
             "disclosure@" + DOT.join(("vulncheck", "com"))),
            ("CVE-2026-119374", ["https://" + sqlite + "/releaselog/3_54_0.html", "https://" + sqlite + "/src/info/9cd4f9e920"],
             "SQLite before 3.54.0 built with FTS5 contains a heap buffer overflow in fts5DoSecureDelete().",
             "nvd@" + DOT.join(("nist", "gov"))),
            ("CVE-2026-116566", ["https://github.com/python/cpython/issues/160898"],
             "socket" + DOT + "getaddrinfo() previously accepted null bytes within *host* and *port* parameters which can cause the "
             "values to be silently truncated.", "cna@python.org"))
        return {"matches": [{"vulnerability": {
                    "id": cve, "dataSource": "https://nvd.nist.gov/vuln/detail/" + cve, "urls": urls, "description": description,
                    "cvss": [{"source": source, "type": "Secondary"}], "cwes": [{"cve": cve, "cwe": "CWE-78", "source": source, "type": "Secondary"}]}}
                    for cve, urls, description, source in records], "descriptor": {"name": "grype"}}

    def test_advisory_records_of_the_scanner_database_pass(self):
        files = self.clean()
        files["netops-1.0.0-linux-amd64-grype.json"] = self.advisory_scan()
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)

    def test_advisory_records_still_refuse_internal_names_and_addresses(self):
        cases = (("urls", "https://nas" + DOT + "lan/advisory", "host name"),
                 ("urls", "https://fixture-host/advisory", "host name"),
                 ("urls", "https://" + PRIVATE_V4 + "/advisory", "network address"),
                 ("dataSource", "https://wiki" + DOT + "corp/CVE-2026-119586", "host name"),
                 ("source", "owner@router" + DOT + "internal", "host name"),
                 ("cwe_source", "owner@gw" + DOT + "home" + DOT + "arpa", "host name"),
                 ("description", "reproduced on fixture-host" + DOT + "local", "host name"),
                 ("description", "reproduced on fixture-host%2elan", "host name"),
                 ("description", "reproduced on " + "rpi" + "5-master", "private marker"),
                 ("description", "reproduced in " + HOME_PATH, "private path"),
                 ("description", "reproduced in a VM on ESXi", "laboratory wording"))
        for key, value, expected in cases:
            with self.subTest(key=key, expected=expected):
                files = self.clean()
                scan = self.advisory_scan()
                vulnerability = scan["matches"][0]["vulnerability"]
                if key == "urls":
                    vulnerability["urls"].append(value)
                elif key == "source":
                    vulnerability["cvss"][0]["source"] = value
                elif key == "cwe_source":
                    vulnerability["cwes"][0]["source"] = value
                else:
                    vulnerability[key] = value
                files["netops-1.0.0-linux-amd64-grype.json"] = scan
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn(expected, out)
                self.assertNotIn(value, out)

    def test_public_hosts_stay_strict_outside_advisory_records(self):
        host = DOT.join(("sqlite", "org"))
        cases = (("netops-1.0.0-linux-amd64-grype.json",
                  {"matches": [], "descriptor": {"name": "grype", "db": {"status": {"from": "https://" + host + "/db.tar.zst"}}}}),
                 ("netops-1.0.0-linux-amd64-grype.json",
                  {"matches": [{"artifact": {"locations": [{"path": "/etc/" + host}]}}], "descriptor": {"name": "grype"}}),
                 ("netops-1.0.0-linux-amd64.cdx.json",
                  {"bomFormat": "CycloneDX", "components": [{"name": "pkg", "externalReferences": [{"url": "https://" + host + "/"}]}]}),
                 ("acceptance-ubuntu-amd64-blackbox.json", report("peer " + host)))
        for name, content in cases:
            with self.subTest(name=name):
                files = self.clean()
                files[name] = content
                rc, out = self.run_gate(files)
                self.assertEqual(rc, 1, out)
                self.assertIn("host name", out)

    def test_actual_assessment_evidence_passes_without_a_filename_host_exemption(self):
        files = self.clean()
        path = pathlib.Path(GATE).with_name("vulnerability-assessments.json")
        files["netops-1.0.0-vulnerability-assessments.json"] = json.loads(path.read_text(encoding="utf-8"))
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)
        files["acceptance-ubuntu-amd64-blackbox.json"] = report("peer gateway" + DOT + "py")
        rc, out = self.run_gate(files)
        self.assertEqual(rc, 1, out)
        self.assertIn("host name", out)

    def test_source_and_release_templates_reject_the_same_addresses(self):
        with patch.object(sys, "path", [os.path.dirname(GATE), *sys.path]):
            import check_source
        root = pathlib.Path(GATE).resolve().parents[1]
        rules = check_source.legacy(root)
        for name in ("env.example", "compose.yaml"):
            template = (root / name).read_text(encoding="utf-8")
            for address in ("127.0.0.1", "::1", "0.0.0.0", "::", "192.0.2.3", "2001:db8::1", PRIVATE_V4):
                with self.subTest(name=name, address=address):
                    content = template + "# " + address + "\n"
                    allowed = address in ("127.0.0.1", "::1")
                    self.assertEqual(self.run_gate({name: content})[0] == 0, allowed)
                    self.assertEqual(not check_source.privacy_text(rules, name, content), allowed)

    def test_template_documentation_filenames_are_not_hosts(self):
        with patch.object(sys, "path", [os.path.dirname(GATE), *sys.path]):
            import check_source
        root = pathlib.Path(GATE).resolve().parents[1]
        rules = check_source.legacy(root)
        for name in ("env.example", "compose.yaml"):
            for line, allowed in (("# See quickstart-1.0.md", True), ("# docs/architecture-1.0.md", True),
                                  ("# See notes-1.0.22.md.", True), ("# quickstart-1.0.md.local", False),
                                  ("# peer router." + "internal", False), ("# https://quickstart-1.0.md", False),
                                  ("HOST=quickstart-1.0.md", False)):
                with self.subTest(name=name, line=line):
                    content = (root / name).read_text() + "#\n" + line + "\n"
                    self.assertEqual(not check_source.privacy_text(rules, name, content), allowed)
                    self.assertEqual(self.run_gate({name: content})[0] == 0, allowed)

    def test_actual_env_example_as_rendered_for_the_release_passes(self):
        with patch.object(sys, "path", [os.path.dirname(GATE), *sys.path]):
            import candidate_manifest
        image, digest = "ghcr.io/radek-cerny-soukr/netops", "sha256:" + "1" * 64
        source = pathlib.Path(GATE).resolve().parents[1] / "env.example"
        rendered = candidate_manifest.pinned_env(str(source), image, digest)
        self.assertIn("NETOPS_IMAGE=%s@%s\n" % (image, digest), rendered)
        self.assertIn("# NETOPS_TRUSTED_SOURCES=\n", rendered)
        files = self.clean()
        files["env.example"] = rendered
        files["compose.yaml"] = source.with_name("compose.yaml").read_text(encoding="utf-8")
        rc, out = self.run_gate(files)
        self.assertNotIn("FAIL env.example", out)
        self.assertEqual(rc, 0, out)
        self.assertIn("report_gate=PASS", out)


if __name__ == "__main__":
    unittest.main()
