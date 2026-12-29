"""Cisco SNMPv3 previews preserve the reason a vault reference was refused."""
import json
from dataclasses import replace
from uuid import uuid4

import pytest
from test_cisco_identity import snmp_request, subject  # noqa: F401 (fixture)

from netops_admin import execute
from netops_admin.access import DeviceAccess
from netops_core import vault


@pytest.mark.parametrize("kind,reason", [
    ("missing", "the vault entry DEMO_AUTH cannot be loaded (VaultError)"),
    ("password", "the vault entry DEMO_AUTH is not a secret entry (kind api-token)"),
])
def test_snmp_user_unusable_reference(subject, tmp_path, kind, reason):  # noqa: F811
    device, runtime, name, _ = subject
    request = snmp_request(subject)
    credentials = {
        "rw": dict(kind="password", login="writer", value=uuid4().hex),
        "ro": dict(kind="password", login="reader", value=uuid4().hex),
        "DEMO_PRIV": dict(kind="api-token", value=device.vault["DEMO_PRIV"]),
    }
    if kind == "password":
        credentials["DEMO_AUTH"] = dict(kind=kind, login="operator", value=device.vault["DEMO_AUTH"])
    path = tmp_path / "vault.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps(dict(version=vault.FILE_VERSION, credentials=credentials)))
    # Keep the simulated CLI, but resolve the references through the real Admin vault reader.
    device.secret_value = DeviceAccess(replace(runtime.config.devices[name], vault=str(path))).secret_value

    preview = execute.preview(runtime, name, request)
    assert preview["result"] == "rejected"
    assert preview["reason_codes"] == ["secret_ref_unusable"]
    assert preview["reasons"] == [f"For auth-pwd, the vault entry DEMO_AUTH cannot be used ({reason})"]
    assert all(entry["value"] not in json.dumps(preview) for entry in credentials.values())
    assert not device.applied_blocks
