from dataclasses import replace
from pathlib import Path
import hashlib
import json
from types import SimpleNamespace
from unittest import TestCase, IsolatedAsyncioTestCase, mock
from fastmcp import FastMCP
from netops import worker
from netops_helper import configuration as c, engine, server
from test_config_block import enrolled
from test_config_full_engine import STATUS

FIXTURE = Path(__file__).parent / 'fixtures/fortios_60f_7_6_8_show.conf'


def wire(raw, expected_command='show'):
    def read(auth, platform, command, **kwargs):
        if command == 'get system status': return 0, STATUS
        assert command == expected_command
        data = raw.encode()
        for start in range(0, len(data), 37):
            kwargs['stdout_consumer'](data[start:start + 37])
        return 0, ''
    return read


class MinimalRealFortiOS(TestCase):
    def setUp(self):
        c._SNAPSHOTS.clear(); c._DIFFS.clear()
        patch = mock.patch.object(engine, 'record'); patch.start(); self.addCleanup(patch.stop)

    def test_whole_anonymized_60f_configuration_through_engine_and_pages(self):
        raw = FIXTURE.read_text()
        self.assertIn('config system replacemsg admin "pre_admin-disclaimer-text"', raw)
        self.assertIn('set append_padding', raw)
        for eol in ('\n', '\r\n'):
            with self.subTest(eol=repr(eol)), mock.patch.object(engine, 'read_from_device', side_effect=wire(raw.replace('\n',eol))) as transport:
                page = engine.config_read(enrolled(), 'fortios', 'all', True, limit=4096)
                first = page; parts = []
                while True:
                    parts.append(page['untrusted_device_output'])
                    if page['next_offset'] is None: break
                    page = engine.config_read(enrolled(), 'fortios', 'all', True,
                        snapshot_id=first['snapshot_id'], offset=page['next_offset'], limit=4096)
                output = ''.join(parts)
                self.assertEqual(len(output.encode()), first['total_bytes'])
                self.assertEqual(hashlib.sha256(output.encode()).hexdigest(), first['content_sha256'])
                # W6: the default read (minimal is an alias of full) publishes every value that is no secret.
                self.assertEqual(first['redaction'], 'full')
                self.assertIn('config system replacemsg admin pre_admin-disclaimer-text', output)
                self.assertRegex(output, r'set append_padding fixture-value-[0-9]+\n')
                self.assertGreater(output.count('fixture-value-'), 7000)
                self.assertNotRegex(output, r'fixture-value-292\b')  # the password of system admin
                self.assertEqual([call.args[2] for call in transport.call_args_list], ['get system status','show'])

    def test_scoped_dns_configuration_through_engine(self):
        raw = FIXTURE.read_text().split('\nconfig system dns\n', 1)[1].split('\nend\n', 1)[0]
        command = 'show system dns'
        capture = 'config system dns\n' + raw + '\nend\n'
        with mock.patch.object(engine, 'read_from_device', side_effect=wire(capture, command)) as transport:
            answer = engine.config_read(enrolled(), 'fortios', 'system dns')
        self.assertTrue(answer['ok'])
        self.assertEqual([call.args[2] for call in transport.call_args_list], ['get system status', command])
        output = answer['untrusted_device_output']
        self.assertIn('config system dns\n', output)
        self.assertIn('set primary fixture-value-294', output)

    def test_scoped_snmp_credentials_are_redacted_through_engine(self):
        sections = {
            'system snmp community': ('edit 1\n set name "CANARY-COMMUNITY"\n',
                                      ('CANARY-COMMUNITY',)),
            'system snmp user': ('edit snmp-monitor\n set auth-pwd "CANARY-AUTH"\n'
                                 ' set priv-pwd "CANARY-PRIV"\n', ('CANARY-AUTH', 'CANARY-PRIV')),
        }
        for section, (fields, secrets) in sections.items():
            raw = f'config {section}\n {fields} next\nend\n'
            for mode, defaults in (('minimal', False), ('full', False), ('full', True)):
                with self.subTest(section=section, mode=mode, defaults=defaults):
                    command = ('show full-configuration ' if defaults else 'show ') + section
                    with mock.patch.object(engine, 'read_from_device', side_effect=wire(raw, command)):
                        answer = engine.config_read(enrolled(), 'fortios', section,
                                                    redaction=mode, include_defaults=defaults)
                    self.assertTrue(answer['ok'])
                    self.assertIn(f'config {section}', answer['untrusted_device_output'])
                    for secret in secrets:
                        self.assertNotIn(secret, json.dumps(answer))
                    def denied(auth, platform, actual, **kwargs):
                        if actual == command:
                            return 1, ' '.join(secrets)
                        return wire(raw, command)(auth, platform, actual, **kwargs)
                    with mock.patch.object(engine, 'read_from_device', side_effect=denied):
                        with self.assertRaises(ValueError) as error:
                            engine.config_read(enrolled(), 'fortios', section,
                                               redaction=mode, include_defaults=defaults)
                    for secret in secrets:
                        self.assertNotIn(secret, str(error.exception))

    def test_new_grammar_retains_fail_closed_behavior(self):
        for raw in ('config system interface\n set bad/field CANARY-value\nend\n',
                    'config system "CANARY bad header"\nend\n',
                    'config system global\n set hostname "CANARY-unclosed\n'):
            with self.subTest(raw=raw), mock.patch.object(engine, 'read_from_device', side_effect=wire(raw)):
                with self.assertRaisesRegex(ValueError, '^configuration (?:redaction-unverifiable|stream-incomplete)'
                                                        '(?: at line [0-9]+)?(?: in config [^;]+)?; output withheld$'):
                    engine.config_read(enrolled(), 'fortios', 'all', True)
                self.assertFalse(c._SNAPSHOTS)


class MinimalConfigurationClientError(IsolatedAsyncioTestCase):
    async def test_real_mcp_wrapper_keeps_safe_error_category(self):
        c._SNAPSHOTS.clear(); c._DIFFS.clear()
        mcp = FastMCP('configuration-errors')
        @mcp.tool(name='config_read')
        @server._refusals
        def read():
            return engine.config_read(enrolled(), 'fortios', 'all', True)
        bridge = worker.HelperBridge.__new__(worker.HelperBridge)
        bridge.proxy = SimpleNamespace(emitted=None, session_secrets=(), transport_secrets=(),
            request=lambda payload: payload, response=lambda payload: payload)
        with mock.patch.object(engine, 'read_from_device', side_effect=wire('CANARY-private-error\n')), mock.patch.object(engine, 'record'):
            result = await bridge.call(mcp, 'config_read', {})
        # W6: the default read is the full profile; its refusal names the failing line and is not one of the fixed
        # categories of the worker, so it is a generic tool error. Nothing of the device text is shown.
        self.assertTrue(result['isError'])
        self.assertNotIn('CANARY', json.dumps(result))
        self.assertFalse(c._SNAPSHOTS)

    async def test_capture_limit_and_device_refusal_keep_categories_through_real_mcp(self):
        for category in ('capture-limit-exceeded', 'read-refused', 'device-refused'):
            with self.subTest(category=category):
                c._SNAPSHOTS.clear(); c._DIFFS.clear()
                auth = replace(enrolled(), configuration_limits=c.ConfigurationLimits(physical_line_bytes=32))
                mcp = FastMCP('configuration-errors')
                @mcp.tool(name='config_read')
                @server._refusals
                def read():
                    return engine.config_read(auth, 'fortios', 'all', True,
                        redaction='full' if category == 'device-refused' else 'minimal')
                bridge = worker.HelperBridge.__new__(worker.HelperBridge)
                bridge.proxy = SimpleNamespace(emitted=None, session_secrets=(), transport_secrets=(),
                    request=lambda payload: payload, response=lambda payload: payload)
                capture = wire('config system global\nset hostname "CANARY-' + 'x' * 64 + '"\nend\n')
                def transport(auth, platform, command, **kwargs):
                    if category in ('read-refused', 'device-refused') and command == 'show':
                        return 1, 'CANARY-private-device-error'
                    return capture(auth, platform, command, **kwargs)
                with mock.patch.object(engine, 'read_from_device', side_effect=transport), mock.patch.object(engine, 'record'):
                    result = await bridge.call(mcp, 'config_read', {})
                self.assertTrue(result['isError'])
                error = json.loads(result['content'][0]['text'])
                # W6: minimal is an alias of full, whose refusal category is device-refused.
                expected = 'device-refused' if category == 'read-refused' else category
                self.assertEqual(error['code'], -32602)
                self.assertEqual(error['data']['category'], expected)
                self.assertEqual(error['data']['reason'], expected)
                self.assertTrue(error['data']['guidance'])
                self.assertNotIn('CANARY', json.dumps(result))
                self.assertFalse(c._SNAPSHOTS)

    async def test_unknown_failure_and_other_tools_retain_generic_error(self):
        for name, text in (('config_read', 'CANARY-private'),
                           ('ssh_read', 'configuration capture-limit-exceeded; output withheld')):
            mcp = FastMCP('configuration-errors')
            @mcp.tool(name=name)
            @server._refusals
            def read():
                raise ValueError(text)
            bridge = worker.HelperBridge.__new__(worker.HelperBridge)
            bridge.proxy = SimpleNamespace(emitted=None, session_secrets=(), transport_secrets=(),
                request=lambda payload: payload, response=lambda payload: payload)
            result = await bridge.call(mcp, name, {})
            error = json.loads(result['content'][0]['text'])
            self.assertEqual(error, {'code': -32603, 'message': 'Role operation failed'})
            self.assertNotIn('CANARY', json.dumps(result))

    def test_only_exact_safe_failure_is_recognized_even_with_cyclic_causes(self):
        for message, failure in worker._CONFIGURATION_FAILURES.items():
            error = ValueError(message)
            wrapped = RuntimeError('opaque'); wrapped.__cause__ = error; error.__context__ = wrapped
            self.assertEqual(worker._configuration_refusal(wrapped), failure)
            for text in ('CANARY ' + message, message + ' CANARY', 'CANARY-private', ''):
                self.assertIsNone(worker._configuration_refusal(ValueError(text)))
