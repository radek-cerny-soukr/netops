"""Secret value probes over the Auditor paths (docs/security/secret-classes.md).

The FortiOS probes of netops-core/tests/fixtures/secret_value_probes.py (lines in the syntax of the FortiOS 7.6.8
CLI reference with invented values) are added to the secret canary configuration. The configuration then runs
through the Auditor as an operator runs it: `run` with the whole FortiOS catalog (JSON, text and SARIF reports, the
store) and the queries over the store (findings, details, comparison, status). No form of a secret value may reach
a report, the store or a query answer.
"""
from __future__ import annotations

import json
from pathlib import Path
import runpy

import pytest

from netops_auditor import cli, query
from netops_auditor.store import Store
from test_gates import CANARY, DEVICE, NOW, TENANT, dumped, text_of, written

_PROBES = runpy.run_path(str(Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/secret_value_probes.py"))
FORTIOS = [probe for probe in _PROBES["PROBES"] if probe["platform"] == "fortios"]
probe_text = _PROBES["text"]


def _forms(value):
    """The forms of a value that must not appear; the inner part only for a value longer than 8 characters (of a
    shorter one it is empty and would be found in every text)."""
    raw = value.encode()
    forms = {value, json.dumps(value)[1:-1], raw.hex()}
    if len(value) > 8:
        forms.add(value[4:-4])
    return forms


def _run(capsys, config, store, *options):
    argv = ["run", "--platform", "fortios", "--tenant", TENANT, "--device", DEVICE, "--config", str(config),
            "--store", str(store), *options]
    cli.main(argv)
    captured = capsys.readouterr()
    return captured.out + captured.err


@pytest.mark.parametrize("probe", FORTIOS, ids=lambda probe: probe["id"])
def test_fortios_probe_reaches_no_report_store_or_query(probe, tmp_path, capsys):
    text = text_of(CANARY) + probe_text(probe)
    config = written(tmp_path, text, "probe.conf")
    store = tmp_path / "audit.sqlite3"
    blobs = {"json": _run(capsys, config, store, "--json"), "text": _run(capsys, config, store),
             "sarif": _run(capsys, config, store, "--sarif")}
    with Store(store) as opened:
        listing = query.list_findings(opened, TENANT, DEVICE, now=NOW, group_by="object")
        blobs["listing"] = dumped(listing)
        blobs["status"] = dumped(query.audit_status(opened, TENANT, now=NOW))
        blobs["details"] = dumped([query.finding_detail(opened, TENANT, DEVICE, item["fingerprint"], now=NOW)
                                   for item in listing["findings"]])
        runs = tuple(opened.runs_for_device(TENANT, DEVICE))
        blobs["compare"] = dumped(query.compare(opened, TENANT, DEVICE, runs[1]["id"], runs[0]["id"]))
    blobs["store"] = store.read_bytes().decode("utf-8", "replace")
    assert listing["total"] >= 1
    found = sorted((name, where) for name, value in probe["values"].items() for where, blob in blobs.items()
                   if any(form in blob for form in _forms(value)))
    print("PROBE auditor:run %s masked=%s" % (probe["id"], "no" if found else "yes"))
    if probe["secret"]:
        assert not found, (probe["id"], found)
