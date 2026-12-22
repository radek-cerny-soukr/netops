"""FortiADC reads against the recorded Helper results."""
import json
from pathlib import Path

import pytest

from netops_core.plugins.ft.read import adc_monitoring
from netops_core.plugins.ft.read.query_catalog import fortiadc
from support.ft_catalogue import check_catalogue
from test_adc_monitoring_monitoring import DF, Shell, run, safe_text


FIXTURES = Path(__file__).parent / 'fixtures/real/fortiadc/operational-7.6.7'
EXPECTED = json.loads((FIXTURES / 'expected.json').read_text())


def test_catalogue_and_monitoring_contracts():
    check_catalogue("fortiadc", fortiadc.QUERIES)
    assert adc_monitoring.COMMANDS == {k: tuple(v) for k, v in EXPECTED['commands'].items()}
    assert adc_monitoring.RECIPES == set(EXPECTED['recipes'])
    assert adc_monitoring.NTP_TIMEOUT == EXPECTED['timeout']


@pytest.mark.parametrize('recipe,change', [
    ('disk_usage', None), ('ntp_status', None),
    ('disk_usage', DF + '\n--More--'), ('disk_usage', 'Command fail.'),
    ('ntp_status', 'Parsing error'),
    ('admin_sessions', 'single'), ('admin_sessions', 'double'), ('admin_sessions', 'refused'),
    ('admin_sessions', 'permission denied'), ('admin_sessions', 'unknown action'),
])
def test_monitoring_response_and_commands(recipe, change):
    # Refusals and pagination are derived from the measured monitoring fixtures.
    key = recipe + "/" + ("pagination" if change and change.endswith("--More--") else change or "default")
    response, commands, timeouts = EXPECTED["cases"][key]
    if change in ('single', 'double', 'refused'):
        change = (FIXTURES / f'admin-sessions-{change}.out').read_text()
    changes = {adc_monitoring.COMMANDS[recipe][0]: change} if change else {}
    after = Shell(changes)
    result = run(after, recipe, 10)
    # The whole response mapping, normalized as when it was recorded (JSON).
    assert isinstance(result, dict)
    assert json.loads(json.dumps(result)) == response
    assert after.commands == commands
    assert after.timeouts == timeouts


def test_unknown_recipe_stops_before_reading():
    shell = Shell()
    with pytest.raises(ValueError, match='^unknown FortiADC monitoring recipe$'):
        run(shell, 'unknown', 10)
    assert not shell.commands


def test_inline_and_operational_masking():
    sample = 'set password "example value"\r\nNTP authentication key: "example value"'
    assert safe_text(sample) == EXPECTED['masked']
    assert 'example' not in safe_text(sample)
