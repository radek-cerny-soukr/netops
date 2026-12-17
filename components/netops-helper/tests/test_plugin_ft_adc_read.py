"""Compare FortiADC reads with the Helper before switching the caller."""

from dataclasses import fields
from functools import partial
from pathlib import Path

import pytest

from netops_core.plugins.ft.read import adc_monitoring
from netops_core.plugins.ft.read.query_catalog import fortiadc
from netops_core.read.query import Query, SequenceQuery
from netops_helper import adc_monitoring as original
from netops_helper.config_fortiadc import verify_identity
from netops_helper.fortiadc_diagnostics import diagnose_refused
from netops_helper.query_catalog.fortiadc import QUERIES
from netops_helper.query_catalog.model import SequenceQuery as OriginalSequence
from netops_helper.sanitize import _LOG_CLI_VALUE, _mask_log_values
from netops_helper.sanitize_forti import redact_operational_credentials
from test_adc_monitoring_monitoring import DF, Shell


safe_text = adc_monitoring.build_safe_text(_LOG_CLI_VALUE, _mask_log_values, redact_operational_credentials)
run = partial(adc_monitoring.run, safe_text=safe_text, verify_identity=verify_identity,
              diagnose_refused=diagnose_refused)
FIXTURES = Path(__file__).parent / 'fixtures/real/fortiadc/operational-7.6.7'


def contract(query):
    values = {field.name: getattr(query, field.name) for field in fields(query)}
    values['slots'] = [(name, slot.inventory, slot.kind, slot.lookup_only) for name, slot in query.slots.items()]
    return values


def test_catalogue_and_monitoring_contracts():
    assert list(fortiadc.QUERIES) == list(QUERIES)
    for name, expected in QUERIES.items():
        actual = fortiadc.QUERIES[name]
        assert type(actual) is (SequenceQuery if isinstance(expected, OriginalSequence) else Query)
        assert contract(actual) == contract(expected), name
    assert adc_monitoring.COMMANDS == original.COMMANDS
    assert adc_monitoring.RECIPES == original.RECIPES
    assert adc_monitoring.NTP_TIMEOUT == original.NTP_TIMEOUT


@pytest.mark.parametrize('recipe,change', [
    ('disk_usage', None), ('ntp_status', None),
    ('disk_usage', DF + '\n--More--'), ('disk_usage', 'Command fail.'),
    ('ntp_status', 'Parsing error'),
    ('admin_sessions', 'single'), ('admin_sessions', 'double'), ('admin_sessions', 'refused'),
    ('admin_sessions', 'permission denied'), ('admin_sessions', 'unknown action'),
])
def test_monitoring_response_and_commands(recipe, change):
    # Refusals and pagination are derived from the measured monitoring fixtures.
    if change in ('single', 'double', 'refused'):
        change = (FIXTURES / f'admin-sessions-{change}.out').read_text()
    changes = {original.COMMANDS[recipe][0]: change} if change else {}
    before, after = Shell(changes), Shell(changes)
    assert run(after, recipe, 10) == original.run(before, recipe, 10)
    assert after.commands == before.commands
    assert after.timeouts == before.timeouts


def test_unknown_recipe_stops_before_reading():
    shell = Shell()
    with pytest.raises(ValueError, match='^unknown FortiADC monitoring recipe$'):
        run(shell, 'unknown', 10)
    assert not shell.commands


def test_inline_and_operational_masking():
    sample = 'set password "example value"\r\nNTP authentication key: "example value"'
    assert safe_text(sample) == original.safe_text(sample)
    assert 'example' not in safe_text(sample)
