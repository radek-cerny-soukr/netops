"""The configuration module of the Helper over the Core and the Fortinet plugin.

The literals are the values of the released 1.0.23 module (`486e505bd`): what the role reads through the plugin host
has to be what the role defined itself."""
import pytest

from netops_core import api, config_baseline, config_compare, config_snapshot, formats
from netops_helper import config_buffers, configuration, plugin_host

# H/configuration.py of 1.0.23, `LINE_DIFF_PLATFORMS` and the Fortinet constants.
RELEASED_LINE_DIFF_PLATFORMS = frozenset((
    'extreme_exos', 'cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos',
    'fortios', 'fortiadc', 'ruckus_unleashed', 'juniper_junos', 'juniper_junos_els'))
RELEASED_SNMP_COMMUNITY_PATHS = frozenset((
    ('system snmp community',), ('switch-controller snmp-community',),
    ('switch-controller managed-switch', 'snmp-community'), ('wireless-controller snmp', 'community')))
RELEASED_PRIVATE_PEM = r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'
RELEASED_HTTP_SCHEME_HEADERS = ('authorization', 'proxy-authorization')


def test_line_diff_platforms_are_the_plugin_set_and_the_other_families():
    from netops_core.plugins.ft.disclosure import config_store
    from netops_core.plugins.ft.read import config_read

    # The two definitions of the plugin (the diff platforms of the read and the store) agree before they are joined.
    assert config_store.LINE_DIFF_PLATFORMS == frozenset(config_read.DIFF_PLATFORMS.values()) == {'fortios', 'fortiadc'}
    # The role's set is the plugin's one and the platforms of the other families, and equals the released one.
    assert configuration.LINE_DIFF_PLATFORMS == RELEASED_LINE_DIFF_PLATFORMS
    assert configuration.LINE_DIFF_PLATFORMS == config_store.LINE_DIFF_PLATFORMS | configuration._OTHER_LINE_DIFF_PLATFORMS
    assert not configuration._OTHER_LINE_DIFF_PLATFORMS & {'fortios', 'fortiadc', 'fortinet'}


def test_the_fortinet_data_of_the_role_is_the_plugins_and_the_released_one():
    assert configuration._SNMP_COMMUNITY_PATHS == configuration.SNMP_COMMUNITY_PATHS == RELEASED_SNMP_COMMUNITY_PATHS
    assert configuration.PRIVATE_PEM.pattern == RELEASED_PRIVATE_PEM
    assert configuration._ft.HTTP_SCHEME_HEADERS == RELEASED_HTTP_SCHEME_HEADERS
    assert configuration.FORTIADC_VISIBILITY_MISMATCH == 'configuration snapshot account visibility mismatch'
    assert configuration.INCOMPARABLE == 'configuration snapshot section, firmware or profile mismatch'


def test_the_classes_of_the_role_are_the_cores():
    assert configuration.Snapshot is config_snapshot.Snapshot
    assert configuration.RedactionVersionChanged is config_snapshot.RedactionVersionChanged
    assert configuration.ConfigurationCaptureBusy is config_snapshot.ConfigurationCaptureBusy
    assert configuration.ConfigurationBaselineError is config_baseline.ConfigurationBaselineError
    assert configuration.HistoryRedactionChanged is config_baseline.HistoryRedactionChanged
    assert configuration.StrictView is config_compare.StrictView
    for name in ('ConfigurationBudgetError', 'ConfigurationRedactionError', 'ConfigurationRefusedError'):
        assert getattr(configuration, name) is getattr(formats, name)
    for name in ('Content', 'ContentBuilder', 'ContentLimitError', 'HiddenRecords', 'ChangedRecords', 'CHUNK'):
        assert getattr(config_buffers, name) is getattr(formats, name)
    # The role keeps its own firmware refusal: the plugin host converts the plugin's one into it.
    assert configuration.UnsupportedConfigurationFirmware is not api.UnsupportedConfigurationFirmware


@pytest.mark.parametrize('platform', ['fortios', 'fortiadc'])
def test_a_policy_refusal_of_the_plugin_stays_a_plain_value_error_of_the_role(platform):
    class Auth:
        ssh_platform = 'cisco_ios'
        read_inventory = {'config_access': ('read', 'compare')}
        port = 22

    for call in (lambda: configuration.require(Auth(), platform, 'read'), lambda: configuration.scope(Auth(), platform)):
        with pytest.raises(ValueError) as refused:
            call()
        assert type(refused.value) is ValueError
        assert str(refused.value) == 'configuration platform is outside target policy'


def test_the_plugin_errors_of_the_profile_checks_are_value_errors_of_the_released_text():
    for platform, profile in (('fortios', 'x'), ('fortiadc', 'fortios-minimal-4')):
        with pytest.raises(ValueError, match='^invalid configuration profile$'):
            configuration._snapshot_profile(profile, platform)
    assert configuration.profile_redaction_version('fortios', 'fortios-minimal-4') == 1
    assert configuration.profile_redaction_version('fortios', 'fortios-full-3:' + 'a' * 64) == 2
    with pytest.raises(ValueError, match='^invalid configuration record$'):
        configuration.project_released('x', 'cisco_ios')


def test_the_line_diff_limit_of_the_plugin_becomes_the_error_of_the_role():
    from netops_helper.config_buffers import ChangedRecords, ContentBuilder

    def content(lines):
        builder = ContentBuilder(1 << 20, serialized_markers=False)
        builder.add(''.join(line + '\n' for line in lines))
        return builder.finish()

    out = ContentBuilder(1 << 20)
    with pytest.raises(configuration.DiffLimitExceeded) as refused:
        configuration._line_diff(content(['a%d' % n for n in range(3100)]), content(['b%d' % n for n in range(3100)]),
                                 out, ChangedRecords())
    assert type(refused.value) is configuration.DiffLimitExceeded
    assert not isinstance(refused.value, config_compare.DiffLimitExceeded)
    assert str(refused.value) == configuration.DIFF_LIMIT_EXCEEDED


def test_the_stream_consumer_stays_the_function_that_the_engine_admits():
    feed = configuration.bounded_consumer(lambda data: None)
    assert (feed.__module__, feed.__qualname__) == (configuration.__name__, 'bounded_consumer.<locals>.feed')


def test_the_history_services_are_the_current_members_of_the_role():
    services = configuration._history_services()
    assert services.require is configuration.require and services.scope is configuration.scope
    assert services.decode_saved_snapshot is configuration._decode_saved_snapshot
    assert services.store.__name__.endswith('history.store')
    assert plugin_host.capability('config_history.ADC_ARCHIVE_MAGIC', 'fortios', services=configuration._NO_HOST) == (
        b'NETOPS-FORTIADC-HISTORY\x00\x01')
