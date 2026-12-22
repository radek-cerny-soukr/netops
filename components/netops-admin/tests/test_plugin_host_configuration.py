"""The configuration group of the Admin host comes from the application boundary, not from an Admin import.

The Admin host binds the Core HelperConfiguration group (the Helper's configuration redaction, as the Admin uses it
for its snapshots). The Admin never imports the Helper's host or configuration, nor the application package that
starts it; the application boundary (netops.bootstrap.role_environment of the Admin role) supplies the group.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = os.pathsep.join(item for item in (
    str(ROOT / "src"), os.environ.get("PYTHONPATH", ""), str(ROOT.parent / "netops-core" / "src")) if item)
SECONDS = 120
# What the Admin modules import on their own and the gates allow: nothing of the Helper (the shared secret dialect
# rules, pure text rules, come from the Extreme plugin through the registry) and the package version, files and
# redaction of the application package.
ALLOWED_HELPER = set()
ALLOWED_APPLICATION = {"netops", "netops.files", "netops.redaction", "netops.redaction_spans"}
MARK = "--- host assembled ---"
# The application package and every role source: the boundary probe imports netops.bootstrap like the worker does.
REPOSITORY = ROOT.parents[1]
BOUNDARY_SOURCES = os.pathsep.join(item for item in (
    str(ROOT / "src"), str(REPOSITORY / "src"),
    *(str(REPOSITORY / "components" / role / "src") for role in ("netops-core", "netops-helper", "netops-auditor")),
    os.environ.get("PYTHONPATH", "")) if item)
PROBE = """
import json, sys
import netops_admin.plugin_host as p
host = p.host()
sys.stderr.write(%r + "\\n")
sys.stderr.flush()
result = {"groups": sorted(vars(host))}
try:
    host.configuration
except p.ConfigurationNotProvided as error:
    result["configuration"] = type(error).__name__
try:
    p.capability("planning", "fortios")
except TypeError as error:
    result["refused"] = str(error)
print(json.dumps(result))
""" % (MARK,)


ROLE_PROBE = """
import json, os
from netops.bootstrap import role_environment
import netops_admin.plugin_host as p
from netops_core.host import HelperConfiguration
directory = role_environment("admin")
result = {"home": os.environ["HOME"], "directory": str(directory)}
configuration = p.host().configuration
result["helper_configuration"] = isinstance(configuration, HelperConfiguration)
from netops_helper import plugin_host as helper
result["helper_members"] = configuration.content_digest.__wrapped__ is helper.host().configuration.content_digest
p.capability("planning", "fortios")
result["planning"] = "selected"
print(json.dumps(result))
"""


def _probe():
    environment = {key: value for key, value in os.environ.items() if not key.startswith("NETOPS_")}
    environment.update(PYTHONPATH=SOURCES)
    done = subprocess.run([sys.executable, "-B", "-X", "importtime", "-c", PROBE], capture_output=True, text=True,
                          env=environment, cwd=str(ROOT), timeout=SECONDS, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    before = done.stderr.split(MARK, 1)[0]
    imported = {line.rsplit("|", 1)[-1].strip() for line in before.splitlines() if line.startswith("import time:")}
    return imported, json.loads(done.stdout)


def test_the_admin_host_imports_neither_the_helper_host_nor_the_application_boundary():
    imported, result = _probe()
    assert "netops_admin.plugin_host" in imported
    helper = {name for name in imported if name == "netops_helper" or name.startswith("netops_helper.")}
    application = {name for name in imported if name == "netops" or name.startswith("netops.")}
    assert helper <= ALLOWED_HELPER, sorted(helper - ALLOWED_HELPER)
    assert application <= ALLOWED_APPLICATION, sorted(application - ALLOWED_APPLICATION)
    # Without the boundary the group stays absent: a plugin call is refused at the host check instead of reaching
    # the Helper, and reading the group names what is missing.
    assert "configuration" not in result["groups"] and "execute" in result["groups"]
    assert result["configuration"] == "ConfigurationNotProvided"
    assert result["refused"] == "incomplete admin host: configuration"


def test_a_fresh_admin_process_started_by_role_environment_has_the_configuration_group(tmp_path):
    """The production start of the Admin role: a fresh process (no conftest) calls netops.bootstrap.role_environment
    ("admin") with a temporary state directory; the Admin host then has the configuration group and a plugin call
    passes the host check, instead of being refused with "incomplete admin host: configuration"."""
    state = tmp_path / "state"
    environment = {key: value for key, value in os.environ.items() if not key.startswith("NETOPS_")}
    environment.update(PYTHONPATH=BOUNDARY_SOURCES, NETOPS_STATE_DIR=str(state))
    done = subprocess.run([sys.executable, "-B", "-c", ROLE_PROBE], capture_output=True, text=True,
                          env=environment, cwd=str(tmp_path), timeout=SECONDS, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    assert json.loads(done.stdout.splitlines()[-1]) == {
        "home": str(state / "admin"), "directory": str(state / "admin"), "helper_configuration": True,
        "helper_members": True, "planning": "selected"}


def test_the_boundary_supplies_the_helper_configuration_group():
    from netops.bootstrap import provide_admin_configuration
    from netops_admin import plugin_host
    from netops_core.host import HelperConfiguration
    from netops_helper import plugin_host as helper_host

    provide_admin_configuration()
    configuration = plugin_host.host().configuration
    helper = helper_host.host().configuration
    assert isinstance(configuration, HelperConfiguration)
    assert configuration.CLI_LINE_END is helper.CLI_LINE_END
    assert configuration.ConfigurationRedactionError is helper.ConfigurationRedactionError
    # The members run the Helper's functions, wrapped so that Admin refusals leave as api errors.
    assert configuration.content_digest.__wrapped__ is helper.content_digest
    assert configuration.content_digest("set hostname lab\n") == helper.content_digest("set hostname lab\n")


def test_the_admin_plans_through_the_supplied_group(fortios_snapshot):
    """A FortiOS plan input is the public form of the snapshot, made with the group the boundary supplied."""
    from netops_admin import engine
    from netops_core.plugins.ft.disclosure import fortios_redact
    from netops_helper import plugin_host as helper_host

    public = engine._fortios_plan_input(fortios_snapshot, None)
    assert bytes(public) == bytes(fortios_redact.public_bytes(fortios_snapshot,
                                                              configuration=helper_host.host().configuration))
    assert bytes(public)
