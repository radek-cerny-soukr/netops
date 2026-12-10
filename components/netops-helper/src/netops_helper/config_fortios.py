import dataclasses
from functools import lru_cache
import json
from pathlib import Path
import re
import shlex

from . import configuration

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
        raise configuration.UnsupportedConfigurationFirmware('config_platform_not_supported: not a FortiOS product')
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
def _policy(version):
    """The field policy of the secret-class scheme (redaction version 2); ordinary reads and backups share it."""
    data = _data(version)
    fields, edits, opaque, secret_fields, unverified, siblings = _groups(data)
    return configuration.FullConfigPolicy('fortios', fields, edits, opaque, _HEADERS, True,
                                         secret_fields=secret_fields, unverified_fields=unverified,
                                         sibling_header_fields=siblings,
                                         secret_names=frozenset(data['secret_names']),
                                         empty_public_fields=_moved_fields())


# The secret fields of the current policies that 1.0.17 and 1.0.18 (value rules RELEASED_VALUE_RULES) published: the
# FortiToken Mobile activation code (class token). Their identifiers list it as public; a record of 1.0.18 is read
# with its value masked (configuration.project_released), and its empty value stays visible.
RELEASED_PUBLIC_FIELDS = ((('user fortitoken',), 'activation-code'),)


def _moved_fields():
    return frozenset((prefix + path, field) for prefix in _PREFIXES for path, field in RELEASED_PUBLIC_FIELDS)


def _released_fields(fields, secret_fields):
    """(fields, secret_fields) of a policy of 1.0.18 or earlier: RELEASED_PUBLIC_FIELDS published."""
    moved = _moved_fields()
    if not moved <= secret_fields or moved & fields:
        raise ValueError('configuration policy release mismatch')
    return fields | moved, secret_fields - moved


@lru_cache(maxsize=4)
def _legacy_policy(version, backup=False):
    """The 1.0.17 allowlist policy (redaction version 1), kept only for its identifier: records it wrote stay
    readable and are compared only with records of the same version."""
    fields, edits, opaque, secret_fields, unverified, siblings = _groups(_data(version))
    fields, secret_fields = _released_fields(fields, secret_fields)
    if backup:
        # 1.0.17 backups hid free-form labels as well.
        location_paths = {
            ('system snmp sysinfo',), ('switch-controller snmp-sysinfo',),
            ('switch-controller managed-switch', 'snmp-sysinfo'), ('wireless-controller snmp',),
            ('wireless-controller global',), ('wireless-controller wtp',),
        }
        free_text = frozenset(
            (path, field) for path, field in fields
            if field in {'alias', 'comment', 'comments', 'description', 'contact-info'}
            or (field == 'location' and tuple(part for part in path if part not in ('global', 'vdom')) in location_paths)
        )
        fields -= free_text
        secret_fields |= free_text
    return configuration.FullConfigPolicy('fortios', fields, edits, opaque, _HEADERS, True,
                                         secret_fields=secret_fields, unverified_fields=unverified,
                                         sibling_header_fields=siblings, redaction_version=1)


def policy_for(firmware, *, backup=False):
    """The field policy for this firmware; a backup uses the same policy as an ordinary read."""
    return _policy(policy_firmware(firmware))


def default_policy():
    """The policy of the newest tested build, for a capture without a firmware identity."""
    return _policy(max(_BUILDS, key=_version))


def legacy_identifier(firmware, *, backup=False):
    """The identifier of the 1.0.17 field policy (redaction version 1) of this firmware, backup or ordinary read."""
    return _legacy_policy(policy_firmware(firmware), backup).identifier


# The one earlier revision of the field policies whose records stay readable. Up to 1.0.17 both policies listed the
# switch-controller lldp-profile field "802", which FortiOS does not have, instead of 802.1-tlvs and 802.3-tlvs;
# nothing else differs. A record of that revision is never redacted again: its stored text is used as stored.
_LLDP_PROFILE = ('switch-controller lldp-profile',)
TLV_FIELDS = ('802.1-tlvs', '802.3-tlvs')
PREDECESSOR_FIELD = '802'


@lru_cache(maxsize=4)
def _predecessor(version, backup=False):
    policy = _legacy_policy(version, backup)
    prefixes = _PREFIXES
    added = frozenset((prefix + _LLDP_PROFILE, field) for prefix in prefixes for field in TLV_FIELDS)
    earlier = frozenset((prefix + _LLDP_PROFILE, PREDECESSOR_FIELD) for prefix in prefixes)
    if not added <= policy.public_fields or earlier & policy.public_fields:
        raise ValueError('configuration policy predecessor mismatch')
    return dataclasses.replace(policy, public_fields=(policy.public_fields - added) | earlier).identifier


@lru_cache(maxsize=4)
def _released(version):
    policy = _policy(version)
    fields, secret_fields = _released_fields(policy.public_fields, policy.secret_fields)
    return dataclasses.replace(policy, secret_fields=secret_fields, public_fields=fields,
                               value_rules=configuration.RELEASED_VALUE_RULES).identifier


def released_identifier(firmware, *, backup=False):
    """The identifier of the 1.0.18 policy (redaction version 2, value rules RELEASED_VALUE_RULES) of this firmware: a
    record it wrote is read through configuration.project_released as one of the current policy. Since redaction
    version 2 an ordinary read and a backup share one policy and so one identifier (fixtures/fortios_values_1_0_18,
    identifiers.json): ``backup`` is accepted for the symmetry with legacy_identifier and does not change it."""
    return _released(policy_firmware(firmware))


def predecessor_identifier(firmware, *, backup=False):
    """The identifier of the field policy before the LLDP TLV fix that redacted a record of this firmware (backup or
    ordinary read; redaction version 1)."""
    return _predecessor(policy_firmware(firmware), backup)


def readable_identifiers(firmware, *, backup=False):
    """Every redaction profile whose stored records of this firmware are read: the current one and version 1."""
    return frozenset((policy_for(firmware, backup=backup).identifier, legacy_identifier(firmware, backup=backup),
                      predecessor_identifier(firmware, backup=backup)))


def predecessor_equivalent(lines, metadata):
    """True when a record of the predecessor policy has exactly the text and metadata the current policy gives:
    no field line hidden as unverified under 802.1-tlvs or 802.3-tlvs (the complete list of unverified fields
    proves it) and no line of the field "802", which the predecessor showed and the current policy hides."""
    count = metadata.get('unverified_count')
    if type(count) is not int:
        return False
    if count:
        labels = metadata.get('unverified_fields')
        if metadata.get('unverified_truncated') is not False or type(labels) is not list:
            return False
        names = {prefix + _LLDP_PROFILE[0] + ' / ' + field
                 for prefix in ('', 'global / ', 'vdom / ') for field in TLV_FIELDS}
        if any(label in names for label in labels):
            return False
    return not any(re.match(rb'\s*set 802(?: |\r?\n|$)', line) for line in lines)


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


def minimal_read_command(section, include_all):
    if isinstance(section, str) and section in _SCOPED_SECTIONS and include_all is False:
        return 'show ' + section
    return configuration.read_command(section, include_all)


def read_command(section, include_all, include_defaults):
    if type(include_defaults) is not bool:
        raise ValueError('invalid configuration defaults option')
    if section in ('switch-controller managed-switch', 'wireless-controller vap') and include_all is False:
        command = 'show ' + section
    else:
        command = minimal_read_command(section, include_all)
    return command.replace('show', 'show full-configuration', 1) if include_defaults else command

_READ_GROUPS = frozenset(('authgrp', 'ftviewgrp', 'fwgrp', 'loggrp', 'netgrp',
                          'secfabgrp', 'sysgrp', 'utmgrp', 'vpngrp', 'wanoptgrp', 'wifi'))
_ACCOUNT_OVERRIDES = frozenset(('accprofile-override', 'vdom-override', 'wildcard', 'remote-auth'))


def _visibility_entries(content, section):
    stack, name, fields, depth = [], None, None, None
    for raw in content.lines():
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
    if (type(content) is not configuration.Content or type(account) is not str or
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
