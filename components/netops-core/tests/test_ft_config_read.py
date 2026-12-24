"""Recorded configuration read results. Inputs derived from the anonymized
FortiGate-80F 8.0.2 status and interface fixtures and the FortiADC-KVM
7.6.7 schedule-group capture documented in test_config_diff_fortios_line.
The host supplies deterministic snapshot IDs, policy IDs and page data.
"""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from netops_core import session, ssh
from netops_core.formats import ConfigurationRedactionError, ContentBuilder
from netops_core.plugins.ft.read import config_read as ft
from netops_core.read import config_read as common


AUTH = SimpleNamespace(alias='edge', login='reader', configuration_limits=None, redaction_secrets=())
VIEW = (None, 0, None, None)
STATUS = ('Version: FortiGate-80F v8.0.2,build0251,260928 (GA.F)\n'
          'Virtual domain configuration: disable\n')
BODY = b'config system interface\n edit port1\n next\nend\n'


class Stream:
    raw_bytes = 0
    maximum = 4096
    limits = SimpleNamespace(physical_line_bytes=1024)
    budget_refusal = None
    frame_prompt = None

    def __init__(self, *args, **kwargs):
        self.builder = ContentBuilder(self.maximum)

    def feed(self, data):
        self.raw_bytes += len(data)
        self.builder.add(data)

    def finish(self):
        return self.builder.finish(), (), 0

    def summary(self):
        return {'unverified_count': 0}

    def close(self):
        self.builder.close()


class Host:
    ConfigurationRedactionError = ConfigurationRedactionError
    StreamRedactor = Stream
    HistoryRedactionChanged = LookupError
    current = True
    discarded = None
    status = STATUS

    @staticmethod
    def FullConfigPolicy(platform, *args, **kwargs):
        return SimpleNamespace(identifier='profile', redaction_version=2)

    def capture(self, limits, *, target):
        return nullcontext()

    def scope(self, auth, platform):
        return platform

    def page_arguments(self, offset, limit):
        assert (offset, limit) == (0, 48000)

    def read_command(self, section, include_all):
        assert section == 'system interface' and not include_all
        return 'show system interface'

    def get_full_snapshot(self, auth, identity, section, **options):
        return SimpleNamespace(text='page', firmware=('FortiADC-KVM', '7.6.7', '0676'),
                               profile='profile', redaction_version=2, redacted_count=1)

    def snapshot_redaction_current(self, snapshot, secrets):
        return self.current

    def snapshot_metadata(self, snapshot):
        return {'configuration_complete': False}

    def read_from_device(self, auth, platform, command, *, stdout_consumer=None):
        assert platform == 'fortinet'
        if command == 'get system status':
            return 0, self.status
        assert command == 'show system interface'
        stdout_consumer(BODY)
        return 0, ''

    def bounded_consumer(self, consumer):
        return consumer

    def cli_refused(self, platform, status):
        return False

    def transport_cause(self, exc):
        return 'timeout' if isinstance(exc, TimeoutError) else None

    def transport_failure(self, code, auth):
        return {'error_code': code}

    def store(self, auth, text, hidden, count, section, firmware, **options):
        assert tuple(text.lines()) == (b'config system interface\n', b' edit port1\n', b' next\n', b'end\n')
        return 'new'

    def retain_backup(self, auth, identity, section, *, platform):
        return (identity, section, platform)

    def retain_history(self, auth, identity, section, *, platform):
        return {'history_retained': True}

    def discard_snapshot(self, identity):
        self.discarded = identity

    def filter_digest(self, *args):
        return 'filter'

    def filtered_snapshot(self, *args):
        return 'page', 4, 1

    def response_content(self, text, secrets, *, profile=None):
        return text if self.current else 'changed'

    def content_digest(self, text):
        return 'digest'

    def payload(self, text, offset, limit):
        return {'untrusted_device_output': text}


def read(host, platform='fortinet', section='system interface', snapshot='', view=VIEW, redaction="full",
         *, defaults=False, persist=False):
    ft.check_profile(platform, redaction)
    return common.config_read(ft.config_read, host, host, AUTH, platform, section, section == "all", snapshot,
                              0, 48000, redaction, defaults, view, persist=persist)


def test_fresh():
    assert read(Host()) == {
        'ok': True, 'target': 'edge', 'platform': 'fortios', 'view': 'running',
        'snapshot_id': 'new', 'snapshot_sha256': 'digest', 'redaction_profile': 'profile',
        'redaction_version': 2, 'redacted_count': 0, 'redaction': 'full', 'include_defaults': False,
        'capture_complete': True, 'section': 'system interface', 'command': 'show system interface',
        'configuration_complete': False, 'config_scope': 'single-vdom-device', 'identity_scope_verified': True,
        'visibility_limitations': ['account-rights-not-verified', 'requested-section-only'],
        'unverified_count': 0, 'history_retained': True, 'untrusted_device_output': 'page',
        'firmware': {'model': 'FortiGate-80F', 'version': '8.0.2', 'build': '0251'},
        'firmware_support': {'status': 'tested', 'platform': 'FortiOS', 'device_version': '8.0.2 build0251',
                             'model': None, 'tested_versions': ['7.6.8 build3744', '8.0.2 build0251'], 'message': None},
    }


def test_cached_filtered():
    assert read(Host(), 'fortiadc', 'system schedule-group sg_now', 'saved', ('line', 0, 'digest', 'filter')) == {
        'ok': True, 'target': 'edge', 'platform': 'fortiadc', 'view': 'running',
        'snapshot_id': 'saved', 'snapshot_sha256': 'digest', 'redaction_profile': 'profile',
        'redaction_version': 2, 'redacted_count': 1, 'redaction': 'full', 'include_defaults': False,
        'capture_complete': True, 'section': 'system schedule-group sg_now',
        'command': 'show system schedule-group sg_now', 'configuration_complete': False,
        'firmware': {'model': 'FortiADC-KVM', 'version': '7.6.7', 'build': '0676'},
        'firmware_support': {'status': 'tested', 'platform': 'FortiADC', 'device_version': '7.6.7 build0676',
                             'model': 'FortiADC-KVM',
                             'tested_versions': ['FortiADC-KVM 7.6.7 build0676'],
                             'message': None},
        'untrusted_device_output': 'page', 'total_lines': 4, 'matched_lines': 1, 'filter_sha256': 'filter',
    }


@pytest.mark.parametrize('view, message', [
    (('line', 0, None, 'wrong'), 'configuration filter changed; restart at offset 0'),
    ((None, 0, 'wrong', None), 'configuration content changed; restart at offset 0'),
])
def test_changed_page_discards_fresh_capture(view, message):
    host = Host()
    with pytest.raises(ValueError) as error:
        read(host, view=view)
    assert str(error.value) == message
    assert host.discarded == 'new'


def test_identity_and_transport():
    host = Host()
    host.status = ''
    with pytest.raises(ValueError) as error:
        read(host)
    assert str(error.value) == 'configuration identity-unverifiable; output withheld'

    def timeout(*args):
        raise TimeoutError()

    host.read_from_device = timeout
    assert read(host) == {'ok': False, 'target': 'edge', 'platform': 'fortios',
                          'section': 'system interface', 'error_code': 'timeout'}


def test_profiles():
    for platform, message in (
        ('fortinet', "redaction_profile_removed: redaction minimal was removed on FortiOS; use redaction='full'"),
        ('fortiadc', 'config_platform_not_supported: full redaction mode required'),
    ):
        with pytest.raises(ValueError) as error:
            read(Host(), platform, redaction='minimal')
        assert str(error.value) == message
    assert ft.baseline_platform('fortinet') == 'fortios'
    assert ft.baseline_platform('fortiadc') == 'fortiadc'
    assert ft.baseline_platform('exos') == 'exos'
    assert ft.DIFF_PLATFORMS == {'fortinet': 'fortios', 'fortios': 'fortios', 'fortiadc': 'fortiadc'}
    assert common.diff_profile({'base_capture': {'redaction_profile': 'profile'}}) == 'profile'
    assert common.diff_profile({}) is None
    mismatch = 'configuration snapshot account visibility mismatch'
    assert ft.visibility_mismatch('fortiadc', ValueError(mismatch))
    assert not ft.visibility_mismatch('fortios', ValueError(mismatch))
    assert not ft.visibility_mismatch('fortiadc', ValueError('other'))


def test_changed_redaction():
    host = Host()
    host.current = False
    with pytest.raises(common.RedactionChanged):
        read(host, 'fortiadc', 'system schedule-group sg_now', 'saved')
    assert host.discarded is None
    with pytest.raises(common.RedactionChanged):
        common.admit_snapshot(host, SimpleNamespace(text='page', profile='profile'), ())
    with pytest.raises(common.RedactionChanged):
        common.filtered_view(host, 'saved', ('line', 0, None, None), 0, 48000, None, current=True)

    def stale():
        raise host.HistoryRedactionChanged()

    with pytest.raises(common.RedactionChanged):
        common.config_read(stale, host)


@pytest.mark.parametrize('stage', ['init', 'feed', 'consumer', 'finish', 'close'])
@pytest.mark.parametrize('host_error', [False, True])
def test_only_stream_redactor_reports_location(stage, host_error):
    class LegacyError(ValueError):
        reason = 'stream-incomplete'

    def fail():
        if host_error:
            raise LegacyError('at line 17 in config example')
        raise ConfigurationRedactionError('stream-incomplete', line=17, context=('example',))

    class FailingStream(Stream):
        def __init__(self, *args, **kwargs):
            if stage == 'init':
                fail()
            super().__init__(*args, **kwargs)
            if stage in ('feed', 'consumer'):
                self.feed = self.reject

        def reject(self, data):
            try:
                fail()
            except ValueError:
                if stage == 'consumer':
                    raise ssh.OutputConsumerError() from None
                raise

        def finish(self):
            if stage == 'finish':
                fail()
            return super().finish()

        def close(self):
            super().close()
            if stage == 'close':
                fail()

    host = Host()
    host.StreamRedactor = FailingStream
    if host_error:
        host.ConfigurationRedactionError = LegacyError
    with pytest.raises(ValueError) as error:
        read(host)
    location = '' if host_error else ' at line 17 in config example'
    assert str(error.value) == 'configuration stream-incomplete' + location + '; output withheld'
    assert error.value.__suppress_context__


@pytest.mark.parametrize('stage', ['feed', 'finish'])
@pytest.mark.parametrize('reason', ['unknown-reason', None, 7])
def test_foreign_redaction_error_without_a_valid_reason(stage, reason):
    """A host error with a missing or unknown category is still withheld, with no context left to forward."""
    class LegacyError(ValueError):
        pass

    def fail():
        error = LegacyError('at line 17 in config example')
        if reason is not None:
            error.reason = reason
        raise error

    class FailingStream(Stream):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            if stage == 'feed':
                self.feed = lambda data: fail()

        def finish(self):
            if stage == 'finish':
                fail()
            return super().finish()

    host = Host()
    host.StreamRedactor = FailingStream
    host.ConfigurationRedactionError = LegacyError
    with pytest.raises(ValueError) as error:
        read(host)
    assert str(error.value) == 'configuration capture-failed; output withheld'
    assert error.value.__suppress_context__


@pytest.mark.parametrize('case, message', [
    ('identity', 'configuration device-refused during identity read; output withheld'),
    ('capture', 'configuration device-refused during capture; output withheld'),
    ('raw', 'configuration transport-contract-failed; output withheld'),
    ('limit', 'configuration capture-limit-exceeded; output withheld'),
    ('consumer', 'configuration redaction-unverifiable; output withheld'),
    ('budget', 'configuration memory budget exhausted; output withheld'),
    ('cause', 'configuration stream-incomplete; output withheld'),
    ('disconnect', 'configuration stream-incomplete; output withheld'),
])
def test_capture_refusal(case, message):
    class RefusedStream(Stream):
        if case == 'budget':
            budget_refusal = 'configuration memory budget exhausted; output withheld'

    class RefusedHost(Host):
        StreamRedactor = RefusedStream

        def read_from_device(self, auth, platform, command, *, stdout_consumer=None):
            if command == 'get system status':
                return int(case == 'identity'), STATUS
            if case == 'limit':
                raise ssh.OutputLimitError()
            if case in ('budget', 'consumer'):
                raise ssh.OutputConsumerError()
            if case == 'cause':
                try:
                    raise ConfigurationRedactionError('stream-incomplete')
                except ValueError:
                    raise ssh.OutputConsumerError() from None
            stdout_consumer(BODY)
            if case == 'disconnect':
                raise session.SessionError('interrupted', code='disconnected')
            return int(case == 'capture'), 'unexpected' if case == 'raw' else ''

    with pytest.raises(ValueError) as error:
        read(RefusedHost())
    assert str(error.value) == message


# Derived from test_fortiadc_operational and the complete export in test_config_backup.
ADC_STATUS = 'Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)\n'
ADC_FULL = (b'config system global\nend\nconfig system interface\nend\n'
            b'config system admin\nedit reader\nset is-system-admin yes\nnext\nend\n'
            b'config system vdom\nedit root\nnext\nend\n'
            b'config security web-vulnerability-scanner task\nend\n'
            b'config security web-vulnerability-scanner integration\nend\n')


class ADCHost(Host):
    command = 'show full-configuration'
    chunks = (ADC_FULL,)
    stored = None

    class StreamRedactor(Stream):
        frame_ended = True

    def fortiadc_history_enabled(self, auth):
        return True

    def read_from_device(self, auth, platform, command, *, stdout_consumer=None):
        assert platform == 'fortiadc'
        if command == 'get system status':
            return 0, ADC_STATUS
        assert command == self.command
        for chunk in self.chunks:
            stdout_consumer(chunk)
        return 0, ''

    def store(self, auth, text, *args, **kwargs):
        self.stored = b''.join(text.lines())
        return 'new'


def test_adc_tls_get():
    host = ADCHost()
    host.command = 'get load-balance client-ssl-profile example'
    host.chunks = (b'comment: hello --Mo', b're-- \r    \rworld')
    result = read(host, 'fortiadc', 'load-balance client-ssl-profile example')
    assert result['normalized_from_get'] is True
    assert result['command'] == host.command
    assert result['visibility_limitations'] == [
        'access-profile-unverified', 'vdom-unverified', 'requested-section-only']
    assert host.stored == (b'config load-balance client-ssl-profile\nedit example\n'
                           b"set comment 'hello world'\nnext\nend\n")


@pytest.mark.parametrize('fault', ['frame', 'tail', 'pager'])
def test_adc_incomplete(fault):
    host = ADCHost()
    if fault == 'frame':
        class Unfinished(Stream):
            frame_ended = False
        host.StreamRedactor = Unfinished
    elif fault == 'tail':
        host.chunks = (ADC_FULL.rsplit(b'config ', 1)[0],)
    else:
        host.chunks = (ADC_FULL, b'--Mo')
    with pytest.raises(ValueError) as error:
        read(host, 'fortiadc', 'all', defaults=True)
    assert str(error.value) == 'configuration stream-incomplete; output withheld'
    assert host.stored is None


@pytest.mark.parametrize('unverified', [False, True])
def test_adc_full(unverified):
    class FullStream(ADCHost.StreamRedactor):
        def summary(self):
            return {'unverified_count': 2 if unverified else 0, 'unsupported_format_count': int(unverified)}

    host = ADCHost()
    host.StreamRedactor = FullStream
    result = read(host, 'fortiadc', 'all', defaults=True)
    assert host.stored == ADC_FULL
    assert result['history_retained'] is True
    assert result['configuration_complete'] is (not unverified)
    assert result['visibility_limitations'] == (
        ['schema-fields-unverified', 'formats-not-verified'] if unverified else [])


def test_persist(monkeypatch):
    calls = []
    policy_for = ft.config_fortios.policy_for

    def record(firmware, **options):
        calls.append(options['backup'])
        return policy_for(firmware, **options)

    monkeypatch.setattr(ft.config_fortios, 'policy_for', record)
    assert read(Host(), persist=True) == ('new', 'system interface', 'fortios')
    assert calls == [True]


def test_scoped_command():
    class ScopedHost(Host):
        def read_from_device(self, auth, platform, command, *, stdout_consumer=None):
            if command == 'get system status':
                return 0, STATUS
            assert command == 'show full-configuration system dns'
            stdout_consumer(b'config system dns\nend\n')
            return 0, ''

        def store(self, auth, text, *args, **kwargs):
            assert b''.join(text.lines()) == b'config system dns\nend\n'
            return 'new'

    result = read(ScopedHost(), section='system dns', defaults=True)
    assert result['command'] == 'show full-configuration system dns'
