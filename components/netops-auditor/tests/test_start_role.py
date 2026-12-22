"""The Auditor start loads only its own part of the Fortinet plugin declaration."""

import json
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[3]
SOURCES = [str(REPO / "src")] + [str(REPO / "components" / f"netops-{name}" / "src")
                                 for name in ("core", "helper", "auditor", "admin")]
PLUGIN = "netops_core.plugins.ft"
# Packages of the plugin that serve only the Helper (read) or the Admin (adapter, plan).
FOREIGN_PACKAGES = tuple(f"{PLUGIN}.{name}" for name in ("read", "adapter", "plan"))
# Disclosure modules declared only for the Helper and the Admin.
FOREIGN_DISCLOSURE = frozenset(f"{PLUGIN}.disclosure.{name}" for name in (
    "config_fortiadc", "config_fortios", "config_profile", "config_store", "credential_steps",
    "identifiers", "fortios_redact", "logs", "sanitize", "sanitize_forti",
))

START = """
import json, sys
sys.path[:0] = {paths!r}
import netops_auditor.cli
from netops_auditor import plugin_host
assert plugin_host.native_registry().role.value == "auditor"
assert plugin_host.registry().operations
print(json.dumps(sorted(sys.modules)))
"""


def _modules_after_auditor_start():
    # A fresh interpreter: the test process itself may already hold modules of other roles.
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", START.format(paths=SOURCES)],
        capture_output=True, text=True, timeout=300,
    )
    assert result.returncode == 0, result.stderr[-4000:]
    return set(json.loads(result.stdout.splitlines()[-1]))


def test_auditor_start_does_not_load_other_roles_or_their_plugin_modules():
    modules = _modules_after_auditor_start()
    assert "netops_auditor.cli" in modules and f"{PLUGIN}.audit" in modules
    roles = sorted(name for name in modules if name.partition(".")[0] in ("netops_helper", "netops_admin"))
    assert roles == []
    foreign = sorted(name for name in modules
                     if name in FOREIGN_PACKAGES or name.startswith(tuple(p + "." for p in FOREIGN_PACKAGES)))
    assert foreign == []
    assert sorted(modules & FOREIGN_DISCLOSURE) == []
