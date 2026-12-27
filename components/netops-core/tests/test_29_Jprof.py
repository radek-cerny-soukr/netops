"""Junos profile resources in the plan layer, independent of the Admin host."""

import hashlib
from importlib import resources
import json
import subprocess
import sys


def test_junos_profile_names_and_bytes_match_the_released_catalog():
    directory = resources.files("netops_core.plugins.ju.plan") / "profiles"
    paths = sorted(directory.glob("*.json"))
    assert len(paths) == 53
    digests = {}
    for path in paths:
        raw = path.read_bytes()
        profile = json.loads(raw)
        assert profile["platform"] == "junos"
        assert path.name == f"junos-{profile['table']}.json"
        assert isinstance(profile["measured"], bool)
        digests[path.name] = hashlib.sha256(raw).hexdigest()

    # Same filename-to-digest encoding as the Admin golden profile check.
    manifest = json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()
    assert hashlib.sha256(manifest).hexdigest() == "957499d96288b3d8bbc107a5a63a0e9a9aea6ee5870c46d2a617c0bafb819948"


def test_junos_resources_are_readable_without_roles_or_plugin_registration():
    script = """
from importlib import resources
import sys
from netops_core import plugins

directory = resources.files("netops_core.plugins.ju.plan") / "profiles"
assert (directory / "junos-interface.json").read_bytes()
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
    "netops_core.plugins.ju", "netops_core.plugins.ju.plan"
}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
