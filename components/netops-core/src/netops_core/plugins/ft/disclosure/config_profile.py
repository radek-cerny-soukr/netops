"""FortiOS and FortiADC rules of the configuration snapshot store: profile, redaction version, access and scope.

Faithful transfer of the Fortinet branches and units of the Helper `configuration` module (1.0.23). The role keeps the
dispatch over the other product families, the snapshot store and the key of the redaction tag, and converts the
errors of this module into its own ``ValueError`` of the same text. Services that stay in the role
(``HelperConfiguration.credential_attribute``) are passed in as arguments.
"""

from __future__ import annotations

import json
import re

from netops_core import api, platforms
from netops_core.disclosure.config_text import MARKER_TEXT, quoted_value
from netops_core.secret_classes import SECRET_CLASS_REDACTION_VERSION, _AUTHORIZATION_SCHEMES

PROFILE = 'fortios-minimal-4'

SNMP_COMMUNITY_PATHS = frozenset((('system snmp community',),
    ('switch-controller snmp-community',), ('switch-controller managed-switch', 'snmp-community'),
    ('wireless-controller snmp', 'community')))
HTTP_SCHEME_HEADERS = ('authorization', 'proxy-authorization')
PRIVATE_PEM = re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----')
CREDENTIAL_HASH = re.compile(r'^\$(?:[0-9]|apr1|2[aby])\$')
FILE_TRANSFER = frozenset(('ftp', 'sftp', 'scp', 'tftp'))

# The stored form of a FortiOS or FortiADC full record (StreamRedactor): `config`, `edit`, `next` and `end` lines
# unindented, `set` lines indented by four blanks; a value word is bare (quoted_value), a JSON string or a
# placeholder of a masked secret field (masked_value, also after ENC).
STORED_SET = re.compile(r'    set ([^ \n]+) (.+)')
STORED_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|[^\s"]+')
# A placeholder added by project_released before the numbering (never a placeholder of a capture: no leading 0).
PROJECTED_MARKER = '<REDACTED:credential#0%d>'
ANY_MARKER = re.compile(r'<REDACTED:credential#(0?)([1-9][0-9]*)>')
PROJECTED_TEXT = re.compile(r'<REDACTED:credential#0[0-9]*>')


def snmp_credential(context, field):
    if context[:1] in (('global',), ('vdom',)):
        context = context[1:]
    return ((field == 'name' and context in SNMP_COMMUNITY_PATHS) or
            (field == 'community' and context == ('system health-check',)))


def header_value_continues(name, value):
    """Whether the value of a credential header is on the following lines: the line ends after the name or after an
    authentication scheme alone (a multi-line FortiOS description, a diagnostic, an obsolete line fold)."""
    return not value or (name.lower() in HTTP_SCHEME_HEADERS and value.lower() in _AUTHORIZATION_SCHEMES)


def _transfer_positions(lower):
    """Indexes of the passwords of ``execute backup|restore <what> <protocol> ...`` (FortiOS CLI reference 7.6/8.0).

    ftp, sftp and scp take ``<file> <server>[:port] <user> <password>``, the password is at protocol + 4. A backup of
    the configuration (``config``, ``full-config``, ``obfuscated-config``, ``yaml-config`` ...) and ``restore config``
    take one more optional password that encrypts the file: after the login for ftp and sftp (protocol + 5), directly
    after the server for tftp, which has no login (protocol + 3), and after the file name for usb (protocol + 2;
    ``usb-mode`` takes it at protocol + 1). ``restore script tftp`` takes a password after the server as well. The log
    backups ``backup disk|memory <log> ftp`` have no file name: the password is at protocol + 3."""
    protocol = next((index for index, word in enumerate(lower) if word in FILE_TRANSFER or word in ('usb', 'usb-mode')),
                    None)
    if protocol is None:
        return set()
    kind = lower[protocol]
    config = len(lower) > 2 and lower[2].endswith('config')
    if kind == 'ftp' and lower[2:3] in (['disk'], ['memory']):
        return {protocol + 3}   # backup disk|memory <log> ftp <server> <user> <password> ...: no file name
    if kind in ('ftp', 'sftp', 'scp'):
        return {protocol + 4} | ({protocol + 5} if config and kind != 'scp' else set())
    if kind == 'tftp':
        return {protocol + 3} if config or lower[2:3] == ['script'] else set()
    return {protocol + (1 if kind == 'usb-mode' else 2)} if config else set()


def cli_secret_positions(words, secret_names):
    """Indexes of the credential values in one command of an embedded script or command list.

    The value after a secret name (``set password X``, ``execute ssh-options password X``; an ENC prefix stays) and
    the positional password of the FortiOS commands that take one: ``diagnose test authserver <kind> <server>
    <user> <password>``, ``execute backup|restore ...`` with ftp, sftp, scp, tftp or usb (see ``_transfer_positions``) and
    ``diagnose debug black-box upload <kind> sftp|ftp|scp <server> <user> <password> ...``.
    """
    lower = [word.lower() for word in words]
    found = set()
    for index, word in enumerate(lower[:-1]):
        if word in secret_names:
            found.add(index + 2 if lower[index + 1] == 'enc' and index + 2 < len(words) else index + 1)
    verb = lower[0] if lower else ''
    if verb in ('diag', 'diagnose') and lower[1:3] == ['test', 'authserver'] and len(words) > 6:
        found.add(6)
    if verb in ('exec', 'execute') and len(lower) > 1 and lower[1] in ('backup', 'restore'):
        found.update(index for index in _transfer_positions(lower) if index < len(words))
    if verb in ('diag', 'diagnose') and lower[1:4] == ['debug', 'black-box', 'upload']:
        protocol = next((index for index, word in enumerate(lower) if word in FILE_TRANSFER), None)
        if protocol is not None and protocol + 3 < len(words):
            found.add(protocol + 3)
    return found


def public_value(values, forbidden):
    return (bool(values) and not (len(values) > 1 and values[0] == 'ENC') and
            all(not PRIVATE_PEM.search(value) and not CREDENTIAL_HASH.match(value) and
                not any(secret and secret in value for secret in forbidden) for value in values))


def masked_value(values, credential):
    """The masked value of a secret field: an ENC prefix (FortiOS and FortiADC ciphertext) stays, the value does not."""
    if len(values) > 1 and values[0] == 'ENC':
        return 'ENC ' + credential()
    return credential()


def stored_words(rest):
    """The words of the value of a stored `set` line, each (stored form, value; None for a placeholder of a masked
    secret field and its ENC prefix); None when the value is not in the stored form."""
    words, position = [], 0
    while True:
        match = STORED_WORD.match(rest, position)
        if match is None:
            return None
        word = match.group(0)
        if word.startswith('"'):
            try:
                value = json.loads(word)
            except ValueError:
                return None
            if type(value) is not str or quoted_value(value) != word:
                return None
        elif MARKER_TEXT.fullmatch(word) or word == 'ENC':
            value = None
        elif quoted_value(word) != word:
            return None
        else:
            value = word
        words.append((word, value))
        position = match.end()
        if position == len(rest):
            return words
        if rest[position] != ' ':
            return None
        position += 1


def project_released(text, platform, *, credential_attribute, released=False):
    """Apply the credential-attribute rule to current records and renumber any later placeholders.

    ``credential_attribute(field, values)`` is the role's service of the same name."""
    if (released is not False or platform not in ('fortios', 'fortiadc') or
            type(text) is not str or PROJECTED_TEXT.search(text)):
        raise api.Unparsed('invalid configuration record')
    added = [0]

    def mask():
        added[0] += 1
        return PROJECTED_MARKER % added[0]

    lines = text.split('\n')
    withheld = 0
    for index, line in enumerate(lines):
        found = STORED_SET.fullmatch(line)
        if found is None:
            continue
        field, rest = found.groups()
        words = stored_words(rest)
        if words is None:
            continue
        values = [word if value is None else value for word, value in words]
        if not credential_attribute(field, values):
            continue
        changed = '    set ' + field + ' ' + masked_value(values, mask)
        if changed != line:
            if not ANY_MARKER.search(line):
                withheld += 1
            lines[index] = changed
    if not added[0]:
        return text, 0, 0
    projected = '\n'.join(lines)
    # Number the placeholders: an added one follows the highest placeholder before it in the text, every later one
    # moves up.
    found = list(ANY_MARKER.finditer(projected))
    highest, order = 0, []
    for position, match in enumerate(found):
        if match.group(1):
            order.append((highest, 1, position))
        else:
            highest = max(highest, int(match.group(2)))
            order.append((int(match.group(2)), 0, position))
    numbers, offset = {}, 0
    for number, new, position in sorted(order):
        offset += new
        numbers[position] = number + offset
    pieces, start = [], 0
    for position, match in enumerate(found):
        pieces += [projected[start:match.start()], '<REDACTED:credential#%d>' % numbers[position]]
        start = match.end()
    pieces.append(projected[start:])
    return ''.join(pieces), withheld, added[0]


def require_single_vdom(status):
    if (not isinstance(status, str) or len(status.encode()) > 65536 or
            any(ord(c) < 32 and c not in "\n\r\t" for c in status) or
            "�" in status):
        raise api.Unparsed("configuration identity could not be verified")
    try:
        identity = platforms.version_record(status)
    except platforms.VersionRecordError:
        raise api.Unparsed("configuration identity could not be verified") from None
    version_lines = [line for line in status.splitlines()
                     if line.lstrip().casefold().startswith("version:")]
    if (len(version_lines) != 1 or
            not re.fullmatch(r"(?:FortiGate|FortiWiFi)-[A-Za-z0-9_.+-]+", identity[0])):
        raise api.Unparsed("configuration identity could not be verified")
    markers = [line for line in status.splitlines()
               if " ".join(line.split()).casefold().startswith("virtual domain configuration")]
    if markers != ["Virtual domain configuration: disable"]:
        raise api.UnsupportedPlatform("config_platform_not_supported: verified single-VDOM mode required")
    return identity


# Branches of the role's dispatchers `_snapshot_profile`, `profile_redaction_version`, `require` and `scope` for
# FortiOS and FortiADC. The role calls them after its branches of the other families.

def snapshot_profile(profile, platform):
    """The FortiOS and FortiADC tail of ``_snapshot_profile``: the minimal FortiOS profile or a full profile."""
    if platform not in ('fortios', 'fortiadc'):
        raise api.UnsupportedPlatform('invalid configuration profile')
    if profile == PROFILE and platform == 'fortios':
        return
    if type(profile) is not str or re.fullmatch(re.escape(platform) + r'-full-[123]:[0-9a-f]{64}', profile) is None:
        raise api.Unparsed('invalid configuration profile')


def profile_redaction_version(platform, profile):
    """The redaction version of a FortiOS or FortiADC capture: a full profile of the secret-class scheme
    ('<platform>-full-3:') is version 2; the minimal profile and the full profiles of 1.0.17 are version 1."""
    return SECRET_CLASS_REDACTION_VERSION if (
        type(profile) is str and profile.startswith(platform + '-full-3:')) else 1


def require(auth, platform, permission):
    """The FortiOS and FortiADC tail of ``require``: the target is enrolled as that product and allows the right."""
    if platform not in ('fortios', 'fortinet', 'fortiadc'):
        raise api.UnsupportedPlatform('config_platform_not_supported')
    if auth.ssh_platform != ('fortiadc' if platform == 'fortiadc' else 'fortinet'):
        raise api.PolicyScopeError('configuration platform is outside target policy')
    rights = auth.read_inventory.get('config_access', ())
    if permission not in rights:
        raise api.PolicyScopeError('config access is not enabled for this target')
    auth.require_tcp_port(auth.port)


def check_scope(auth, platform='fortios'):
    """The FortiOS and FortiADC check of ``scope``; the role keeps the scope tuple (its key and HMAC)."""
    if platform not in ('fortios', 'fortiadc') or auth.ssh_platform != (
            'fortinet' if platform == 'fortios' else 'fortiadc'):
        raise api.PolicyScopeError('configuration platform is outside target policy')
