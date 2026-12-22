"""Class credential-attribute (1.0.19) in the Admin FortiOS public text and plans (docs/security/secret-classes.md).

The value of a `set <attribute> <value>` line whose attribute names a credential is published as a secret
(`ENC <redacted-secret>`, bound by its tag) also when the field policy does not list the attribute: a newer firmware
(DERIVED in the syntax of the FortiOS 7.6.8 SDN connector, netops-core/tests/fixtures/secret_value_probes.py). HTTP
header names, AWS access key ids and network facts stay. A plan previewed before the class (1.0.18 or an earlier
1.0.19) on a device whose configuration holds such a value hashed it in clear: its approval returns `plan_changed`
before any write (docs/security/redaction-versions.md); a plan without such a value is unchanged.
"""
from __future__ import annotations

import json
from pathlib import Path
import runpy

import pytest

from netops_admin import execute, plugin_host
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.errors import Rejected
from approved_apply import approved_apply, plan_hash
from test_af2_fortios_redaction import HEADER, KEY, RedactingFortiOS, _keyed_runtime, _request, leaks

# Synthetic probes are split so secret scanners do not flag them.
_AWS_ACCESS_ID = "".join(('ASIA', 'PRB0EXAMPLE7Q2LM'))

SECRET = "PrbAdmAttr7Kq2Lw9Xc4Vn8Bz1Hf3"
BLOCK = ["config system sdn-connector",
         '    edit "k8s-prb"',
         "        set type kubernetes",
         '        set server "192.0.2.80"',
         "        set server-port 6443",
         '        set service-account-key "%s"' % SECRET,
         "    next",
         "end"]
_PROBES = runpy.run_path(str(Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/secret_value_probes.py"))


def _probe_text(identifier):
    probe = next(item for item in _PROBES["PROBES"] if item["id"] == identifier)
    return probe, _PROBES["text"](probe)


def test_public_text_masks_the_value_and_keeps_names_ids_and_facts():
    public = fortios_redact.public_text(HEADER + "\n".join(BLOCK) + "\n", KEY,
                 configuration=plugin_host.host().configuration)
    assert SECRET not in public
    assert '        set service-account-key ' + fortios_redact.PLACEHOLDER in public
    for fact in ('edit "k8s-prb"', "set type kubernetes", 'set server "192.0.2.80"', "set server-port 6443"):
        assert fact in public
    for identifier, kept in (("fos-http-headers-table", 'set key "Authorization"'),
                             ("fos-sdn-aws", f'set access-key "{_AWS_ACCESS_ID}"')):
        probe, text = _probe_text(identifier)
        public = fortios_redact.public_text(HEADER + text, KEY, configuration=plugin_host.host().configuration)
        assert kept in public
        assert all(value not in public for value in probe["values"].values())


def test_a_change_of_such_a_field_is_refused_in_a_plan():
    assert fortios_redact.plan_refusal({}, {}, {"service-account-key": SECRET}, "system sdn-connector",
               configuration=plugin_host.host().configuration) == [
        "service-account-key"]
    assert fortios_redact.plan_refusal({}, {}, {"server-port": "6443"}, "system sdn-connector",
               configuration=plugin_host.host().configuration) == []


@pytest.mark.parametrize("held", [True, False])
def test_a_plan_previewed_before_the_class_is_plan_changed_only_with_such_a_value(tmp_path, monkeypatch, held):
    device = RedactingFortiOS()
    if held:
        device.snapshot_extra = device.snapshot_extra + BLOCK
    runtime = _keyed_runtime(tmp_path, device)
    with monkeypatch.context() as earlier:
        # The public text of a Helper and Admin without the class: the plan hashes the value in clear.
        earlier.setattr(plugin_host.host().configuration, "credential_attribute", lambda name, values: False)
        approved = plan_hash(runtime, "lab", _request())[0]
    if held:
        with pytest.raises(Rejected) as caught:
            execute.apply(runtime, "lab", _request(), expected_plan_sha256=approved)
        assert caught.value.reason_codes == ["plan_changed"]
        assert SECRET not in str(caught.value) and leaks(str(caught.value)) == []
        assert "new-host" not in device.addresses
    else:
        record = approved_apply(runtime, "lab", _request(), expected_plan_sha256=approved)
        assert record["result"] == "confirmed", record
        assert SECRET not in json.dumps(record)
