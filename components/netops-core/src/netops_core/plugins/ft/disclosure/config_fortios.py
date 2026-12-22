from functools import lru_cache
import json
from pathlib import Path
import re
import shlex

from netops_core.api import UnsupportedConfigurationFirmware
from netops_core.host import HelperConfiguration
from netops_core.formats import Content
from ..identity.fortios import without_utf8_bom

# Tested builds, one field policy config-fortios-<version>.json each. They are not a
# gate: another version or build is read with the nearest policy (policy_firmware) and firmware_support "untested".
# The policy names the secret fields; every other field is published, also one it does not list (a newer firmware),
# unless its name is one of the explicit secret names (docs/security/secret-classes.md).
_BUILDS = {'7.6.8': '3744', '8.0.2': '0251'}
_HEADERS = frozenset(('config-version', 'conf_file_ver', 'buildno', 'global_vdom'))
_SCOPED_SECTIONS = frozenset((
    'router bgp', 'router ospf', 'system dhcp server', 'firewall vip',
    'system ntp', 'system dns', 'log syslogd setting', 'system snmp sysinfo',
    'system snmp community', 'system snmp user', 'system ha', 'system sdwan',
    'system dns-database', 'firewall addrgrp', 'vpn ipsec phase2-interface',
))


def _firmware(firmware):
    # The product kind and a well-formed version are real boundaries; the version and build are not.
    if (type(firmware) is not tuple or len(firmware) != 3 or
            not all(type(value) is str for value in firmware) or
            not re.fullmatch(r'(?:FortiGate|FortiWiFi)-[A-Za-z0-9_.+-]+', firmware[0])):
        raise UnsupportedConfigurationFirmware('config_platform_not_supported: not a FortiOS product')
    if (not re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}', firmware[1]) or
            not re.fullmatch(r'[0-9]{4,6}', firmware[2]) or len(firmware[0]) > 64):
        raise ValueError('configuration identity could not be verified')
    return firmware


def _version(text):
    return tuple(int(part) for part in text.split('.'))


def policy_firmware(firmware):
    """The version of the field policy for this firmware: the tested version itself; otherwise the nearest policy
    of the same major.minor, else the nearest lower version, else the nearest version."""
    version = _version(_firmware(firmware)[1])
    if _BUILDS.get(firmware[1]) == firmware[2]:
        return firmware[1]
    tested = sorted(_BUILDS, key=_version)

    def distance(candidate):
        return tuple(abs(a - b) for a, b in zip(_version(candidate), version))

    same = [candidate for candidate in tested if _version(candidate)[:2] == version[:2]]
    if same:
        return min(same, key=lambda candidate: (distance(candidate), _version(candidate)))
    lower = [candidate for candidate in tested if _version(candidate) < version]
    if lower:
        return lower[-1]
    return min(tested, key=lambda candidate: (distance(candidate), _version(candidate)))


def firmware_support(firmware, function='config_read and config_snapshot for FortiOS'):
    """firmware_support (netops_core.tested) of a FortiOS (model, version, build) against the tested builds."""
    from netops_core import tested
    firmware = _firmware(firmware)
    return tested.support('FortiOS', firmware[1] + ' build' + firmware[2],
                          [version + ' build' + build for version, build in sorted(_BUILDS.items())],
                          function=function)


_PREFIXES = ((), ('global',), ('vdom',))
_SIBLING_HEADERS = ((('system automation-action', 'http-headers'), 'key', 'value'),
                    (('icap profile', 'icap-headers'), 'name', 'content'))


@lru_cache(maxsize=4)
def _data(version):
    data = json.loads(Path(__file__).with_name('config-fortios-' + version + '.json').read_text())
    if data['version'] != version:
        raise ValueError('configuration policy identity mismatch')
    return data


def _groups(data):
    fields = frozenset((prefix + tuple(path), field)
                       for prefix in _PREFIXES for path, field in data['fields'])
    edits = frozenset(prefix + tuple(path) for prefix in _PREFIXES for path in data['edits'])
    edits = edits | frozenset((('vdom',),))
    opaque = frozenset(prefix + tuple(path) for prefix in _PREFIXES for path in data['opaque'])
    secret_fields = frozenset((prefix + tuple(path), field)
                              for prefix in _PREFIXES for path, field in data['secret_fields'])
    unverified = frozenset((prefix + tuple(path), field)
                           for prefix in _PREFIXES for path, field in data['unverified_fields'])
    siblings = frozenset((prefix + path, name, value)
                         for prefix in _PREFIXES for path, name, value in _SIBLING_HEADERS)
    return fields, edits, opaque, secret_fields, unverified, siblings


@lru_cache(maxsize=4)
def _policy(version, policy_type):
    """The field policy of the secret-class scheme (redaction version 2); ordinary reads and backups share it."""
    data = _data(version)
    fields, edits, opaque, secret_fields, unverified, siblings = _groups(data)
    return policy_type('fortios', fields, edits, opaque, _HEADERS, True,
                       secret_fields=secret_fields, unverified_fields=unverified,
                       sibling_header_fields=siblings,
                       secret_names=frozenset(data['secret_names']),
                       empty_public_fields=frozenset(
                           (prefix + ('user fortitoken',), 'activation-code')
                           for prefix in _PREFIXES))


def policy_for(firmware, *, configuration: HelperConfiguration, backup=False):
    """The field policy for this firmware; a backup uses the same policy as an ordinary read."""
    return _policy(policy_firmware(firmware), configuration.FullConfigPolicy)


def default_policy(*, configuration: HelperConfiguration):
    """The policy of the newest tested build, for a capture without a firmware identity."""
    return _policy(max(_BUILDS, key=_version), configuration.FullConfigPolicy)


def verify_identity(status):
    from netops_core import platforms
    if (type(status) is not str or len(status.encode()) > 65536 or
            any(ord(char) < 32 and char not in '\r\n\t' for char in status) or '\ufffd' in status):
        raise ValueError('configuration identity could not be verified')
    versions = [line for line in status.splitlines() if line.lstrip().casefold().startswith('version:')]
    if len(versions) != 1:
        raise ValueError('configuration identity could not be verified')
    try:
        firmware = platforms.version_record(status)
    except platforms.VersionRecordError:
        raise ValueError('configuration identity could not be verified') from None
    firmware = _firmware(firmware)
    markers = [line for line in status.splitlines()
               if ' '.join(line.split()).casefold().startswith('virtual domain configuration')]
    single = markers == ['Virtual domain configuration: disable']
    return firmware, {
        'config_scope': 'single-vdom-device' if single else 'device-account-visible',
        'configuration_complete': False,
        'identity_scope_verified': single,
        'visibility_limitations': [] if single else ['vdom-coverage-not-verified'],
    }


def minimal_read_command(section, include_all, *, configuration: HelperConfiguration):
    if isinstance(section, str) and section in _SCOPED_SECTIONS and include_all is False:
        return 'show ' + section
    return configuration.read_command(section, include_all)


def read_command(section, include_all, include_defaults, *, configuration: HelperConfiguration):
    if type(include_defaults) is not bool:
        raise ValueError('invalid configuration defaults option')
    if section in ('switch-controller managed-switch', 'wireless-controller vap') and include_all is False:
        command = 'show ' + section
    else:
        command = minimal_read_command(section, include_all, configuration=configuration)
    return command.replace('show', 'show full-configuration', 1) if include_defaults else command

_READ_GROUPS = frozenset(('authgrp', 'ftviewgrp', 'fwgrp', 'loggrp', 'netgrp',
                          'secfabgrp', 'sysgrp', 'utmgrp', 'vpngrp', 'wanoptgrp', 'wifi'))
_ACCOUNT_OVERRIDES = frozenset(('accprofile-override', 'vdom-override', 'wildcard', 'remote-auth'))


def _visibility_entries(content, section):
    stack, name, fields, depth = [], None, None, None
    for index, raw in enumerate(content.lines()):
        if index == 0:
            raw = without_utf8_bom(raw)
        line = raw.decode('ascii').strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('set ') and fields is None:
            continue
        words = shlex.split(line, comments=False, posix=True)
        if not words:
            continue
        command = words[0]
        if command == 'config':
            stack.append(('config', ' '.join(words[1:])))
        elif command == 'edit':
            configs = tuple(value for kind, value in stack if kind == 'config')
            if configs in ((section,), ('global', section)):
                name, fields, depth = words[1], {}, len(stack) + 1
            stack.append(('edit', words[1]))
        elif command in ('next', 'end'):
            if stack:
                kind, value = stack.pop()
                if kind == 'edit' and len(stack) + 1 == depth and fields is not None:
                    yield name, fields
                    name, fields, depth = None, None, None
        elif command in ('set', 'unset') and fields is not None and len(stack) == depth:
            configs = tuple(value for kind, value in stack if kind == 'config')
            if configs in ((section,), ('global', section)):
                if words[1] in _READ_GROUPS | _ACCOUNT_OVERRIDES | {'scope', 'cli-show', 'accprofile'}:
                    values = fields.setdefault(words[1], [])
                    if len(values) < 2:
                        values.append(tuple(words[2:]))


def assess(content, account, identity):
    if (type(content) is not Content or type(account) is not str or
            not 1 <= len(account) <= 256 or any(ord(char) < 32 for char in account)):
        raise ValueError('configuration scope could not be assessed')
    assigned, accounts = None, 0
    for name, fields in _visibility_entries(content, 'system admin'):
        if name == account:
            accounts += 1
            if (all(fields.get(key, [('disable',)]) == [('disable',)] for key in _ACCOUNT_OVERRIDES) and
                    len(fields.get('accprofile', [])) == 1 and len(fields['accprofile'][0]) == 1):
                assigned = fields['accprofile'][0][0]
    profiles, readable = 0, False
    if accounts == 1 and assigned is not None:
        for name, fields in _visibility_entries(content, 'system accprofile'):
            if name == assigned:
                profiles += 1
                readable = (fields.get('scope') == [('global',)] and
                            fields.get('cli-show') == [('enable',)] and
                            all(fields.get(group) in ([('read',)], [('read-write',)]) for group in _READ_GROUPS))
    metadata = dict(identity)
    metadata['visibility_limitations'] = list(identity['visibility_limitations'])
    if not (accounts == profiles == 1 and readable):
        metadata['visibility_limitations'].append('account-rights-not-verified')
    for index, unused in enumerate(_visibility_entries(content, 'vdom')):
        if index:
            if 'vdom-coverage-not-verified' not in metadata['visibility_limitations']:
                metadata['visibility_limitations'].append('vdom-coverage-not-verified')
            metadata['identity_scope_verified'] = False
            metadata['config_scope'] = 'device-account-visible'
            break
    metadata['configuration_complete'] = not metadata['visibility_limitations'] and metadata['identity_scope_verified']
    return metadata
