"""The stream redactor of the FortiOS and FortiADC configuration and its field policy.

A capture is fed in pieces; the redactor checks the structure, masks the values of the secret classes and keeps only
the masked text. What it needs of the role arrives as a parameter: the memory budget, the free memory and the rule of
the credential attributes."""

from collections import OrderedDict
import codecs
from dataclasses import dataclass
import hashlib
import json
import re
import shlex
import sys
from types import SimpleNamespace

from netops_core import prompt
from netops_core.config_limits import ConfigurationLimits
from netops_core.disclosure import config_text
from netops_core.formats import (ConfigurationBudgetError, ConfigurationRedactionError, ConfigurationRefusedError,
                                 ContentBuilder, ContentLimitError, HiddenRecords)
from netops_core.secret_classes import (SECRET_CLASS_REDACTION_VERSION,
                                        mask_labeled_secret_values, mask_url_userinfo, mask_webhook_path_secrets)
from . import config_fortios, config_profile as _ft

_MARKER_TEXT = config_text.MARKER_TEXT
_FORTIADC_REFUSAL = re.compile(
    r"Parsing error at '[A-Za-z0-9_.-]{1,64}'\. err=-?[0-9]{1,6}"
    r'|Command fail\. Return code is [+-]?[0-9]{1,6} \((?:[^()\r\n]{1,128}|\(null\))\)')
_HEADER = re.compile(r'^#(?:config-version|conf_file_ver|buildno|global_vdom)(?:[= :].*)?$')


@dataclass(frozen=True)
class FullConfigPolicy:
    platform: str
    public_fields: frozenset = frozenset()
    public_edit_sections: frozenset = frozenset()
    opaque_sections: frozenset = frozenset()
    header_keys: frozenset = frozenset()
    allow_vdom: bool = False
    secret_fields: frozenset = frozenset()
    unverified_fields: frozenset = frozenset()
    inline_header_fields: frozenset = frozenset()
    sibling_header_fields: frozenset = frozenset()
    # Names of fields that hold a secret wherever they occur; they classify a field that the policy does not list
    # (a newer firmware). An exact name, never a part of one (key-chain, public-key and rekey are no secrets).
    secret_names: frozenset = frozenset()
    redaction_version: int = SECRET_CLASS_REDACTION_VERSION
    # Fields whose empty value is safe to show. The value rules bind this behavior.
    empty_public_fields: frozenset = frozenset()

    def __post_init__(self):
        if (self.platform not in ('fortios', 'fortiadc') or type(self.allow_vdom) is not bool or
                type(self.redaction_version) is not int or self.redaction_version != SECRET_CLASS_REDACTION_VERSION):
            raise ValueError('invalid full configuration policy')
        groups = (self.public_fields, self.public_edit_sections, self.opaque_sections, self.header_keys, self.secret_fields, self.unverified_fields,
                  self.inline_header_fields, self.sibling_header_fields, self.secret_names, self.empty_public_fields)
        if any(type(group) is not frozenset or len(group) > 65536 for group in groups):
            raise ValueError('invalid full configuration policy')
        def path_ok(path):
            return (type(path) is tuple and 1 <= len(path) <= 32 and
                    all(type(part) is str and len(part) <= 256 and
                        all(re.fullmatch(self.grammar, word) for word in part.split(' ')) for part in path))
        if any(type(item) is not tuple or len(item) != 2 or not path_ok(item[0]) or
               type(item[1]) is not str or not re.fullmatch(self.grammar, item[1])
               for item in self.public_fields | self.secret_fields | self.unverified_fields | self.inline_header_fields |
               self.empty_public_fields):
            raise ValueError('invalid full configuration policy')
        if any(type(item) is not tuple or len(item) != 3 or not path_ok(item[0]) or
               any(type(field) is not str or not re.fullmatch(self.grammar, field) for field in item[1:]) or
               item[1] == item[2] for item in self.sibling_header_fields):
            raise ValueError('invalid full configuration policy')
        if len({item[0] for item in self.sibling_header_fields}) != len(self.sibling_header_fields):
            raise ValueError('invalid full configuration policy')
        if any(not path_ok(path) for group in (self.public_edit_sections, self.opaque_sections) for path in group):
            raise ValueError('invalid full configuration policy')
        if any(type(key) is not str or not re.fullmatch(self.grammar, key) for key in self.header_keys):
            raise ValueError('invalid full configuration policy')
        if any(type(name) is not str or not re.fullmatch(self.grammar, name) for name in self.secret_names):
            raise ValueError('invalid full configuration policy')

    @property
    def grammar(self):
        return r'[A-Za-z][A-Za-z0-9_+-]*' if self.platform == 'fortiadc' else r'[A-Za-z0-9][A-Za-z0-9_+().-]*'

    @property
    def identifier(self):
        material = (self.platform, sorted(self.public_fields), sorted(self.public_edit_sections),
                    sorted(self.opaque_sections), sorted(self.header_keys), self.allow_vdom, sorted(self.secret_fields), sorted(self.unverified_fields), "embedded-cli-6",
                    sorted(self.inline_header_fields), sorted(self.sibling_header_fields))
        material = (*material, sorted(self.secret_names), _VALUE_RULES)
        digest = hashlib.sha256(json.dumps(material, separators=(',', ':')).encode()).hexdigest()
        return self.platform + '-full-3:' + digest

    def secret(self, item):
        """A field whose value is a secret: listed as one, or not listed at all and named like one."""
        return item in self.secret_fields or (
            item[1] in self.secret_names and item not in self.public_fields and item not in self.unverified_fields
            and item not in self.inline_header_fields)

    def opaque(self, path):
        return any(path[:len(prefix)] == prefix for prefix in self.opaque_sections)

    def header(self, line):
        found = re.fullmatch(r'#([a-z][a-z0-9_-]*)(?:[= :].*)?', line)
        return found is not None and found.group(1) in self.header_keys


def _snmp_credential(context, field):
    return _ft.snmp_credential(context, field)


_HTTP_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_HTTP_HEADER = re.compile('(' + _HTTP_TOKEN + '):([ \t]*)([^\r\n]*)')
_HTTP_AUTH_SCHEME = re.compile('(' + _HTTP_TOKEN + '[ \t]+)[^ \t].*')
_HTTP_CREDENTIAL_HEADERS = ('authorization', 'proxy-authorization', 'x-api-key', 'cookie', 'set-cookie')
_HEADER_NAME_FIELDS = frozenset(('key', 'name', 'header', 'header-name', 'http-header-name'))
_HEADER_VALUE_FIELDS = frozenset(('value', 'content', 'header-value', 'http-header-value'))


def _credential_header(name):
    """An HTTP header whose value is a credential (secret class http-credential): Authorization and
    Proxy-Authorization, Cookie and Set-Cookie, X-Api-Key and every *-token header."""
    name = name.lower()
    return name in _HTTP_CREDENTIAL_HEADERS or name.endswith('-token')


_quote_open = config_text.quote_open
_closing_quote = config_text.closing_quote


def credential_headers(line):
    """``[(name start, name, separator, value start, value end, bounded)]`` of the credential headers of one line
    (the grammar is `netops_core.disclosure.config_text.credential_headers`; the role decides which names)."""
    return config_text.credential_headers(line, _credential_header)


def header_value_continues(name, value):
    return _ft.header_value_continues(name, value)


def mask_credential_headers(lines, mask, *, folded=False):
    """``(lines, continues)``: the lines of one text with the value of every credential header replaced by
    ``mask(name, value)``; the lead, the name, the separator and the trailing blanks stay.

    A header whose value is empty or a scheme alone continues on the following lines, which ``mask`` replaces (their
    indentation stays): indented lines (an obs-fold) up to the first line without indentation, or lines without
    indentation up to the next header line or the end of the text (a FortiOS quoted value). The first of them after
    an empty value is the value of the header (``mask(name, text)`` keeps its scheme), any other one is masked whole
    (``mask(None, text)``). ``folded`` starts with the continuation of a header of a previous text (the line before),
    where only indented lines continue its value; ``continues`` tells whether the value of the last header may
    continue after the last line."""
    out = list(lines)
    mode = 'indented' if folded else None
    pending = None   # the name of a header whose value is empty: its scheme can start the next line
    for index, line in enumerate(lines):
        if mode is not None:
            content = line.strip(' \t')
            indented = line[:1] in (' ', '\t')
            if not content:
                if mode == 'indented':
                    mode = None
                continue
            if (indented and mode in ('first', 'indented')) or (
                    not indented and mode in ('first', 'lines') and not _HEADER_LINE.fullmatch(line)):
                start = len(line) - len(line.lstrip(' \t'))
                out[index] = line[:start] + mask(pending, content) + line[start + len(content):]
                mode, pending = 'indented' if indented else 'lines', None
                continue
            mode = pending = None
        headers = credential_headers(line)
        if headers:
            _, name, _, start, end, bounded = headers[-1]
            if not bounded and header_value_continues(name, line[start:end]):
                mode, pending = 'first', None if end > start else name
        for _, name, _, start, end, _ in reversed(headers):
            value = line[start:end]
            if not header_value_continues(name, value):
                line = line[:start] + mask(name, value) + line[end:]
        out[index] = line
    return out, mode is not None


# Value rules of the secret classes inside a published value (docs/security/secret-classes.md). Each masks the value
# only; the label, scheme, host, path and the other parameters stay. Part of the policy identifier.
# 3 (1.0.19): also the token in the path of an incoming webhook URL (netops_core.secret_classes.WEBHOOK_PATH_FORMS),
# the JSON members routing_key and service_key, the value after the labels routing_key, service_key and activation-code
# in any text (a comment; netops_core.secret_classes.mask_labeled_secret_values, as the Admin output and the gateway
# mask it). An empty activation code remains visible.
_VALUE_RULES = 'secret-class-values-3'
_PEM_BLOCK = re.compile(r'(-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----)(.*?)(-----END \2-----|\Z)', re.S)
_HASH_TOKEN = re.compile(r'(?<![^\s"\'=:,(\[{])\$(?:1|2[aby]?|5|6|8|9|apr1|y)\$[^\s"\',;)\]}]+')
_HEADER_LINE = re.compile(r'([ \t]*)(' + _HTTP_TOKEN + r')([ \t]*:[ \t]*)([^\r\n]*?)([ \t]*)')
_URL_QUERY = re.compile(r'(?i)([?&](?:token|apikey|api_key|access_token|sig|signature|password)=)([^&#\s"\']+)')
# A line of a free-format value: a line end, an escaped one (\r\n, \n) or %0a (the line end of a custom command).
_CLI_LINE_END = re.compile(r'(\r?\n|\\r\\n|\\n|%0[aA])')
_CLI_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s"\']+')


def _cli_secret_positions(words, secret_names):
    return _ft.cli_secret_positions(words, secret_names)


_ENC_VALUE = re.compile(r'(?<![\w-])(ENC[ \t]+)("[^"\r\n]*"|[^\s"]+)')
# Preserve markers already published by Helper or FortiOS Admin (fortios_redact.SECRET) when masking the text again.
_PUBLISHED_MARKER = config_text.PUBLISHED_MARKER
_published_userinfo = config_text.published_userinfo
_SHELL_ARGUMENT = re.compile(r'[A-Za-z0-9_./+-]+|--?[A-Za-z0-9][A-Za-z0-9_-]*=[A-Za-z0-9_./+-]+')


def _public_value(values, forbidden):
    return _ft.public_value(values, forbidden)


def _masked_value(values, credential):
    return _ft.masked_value(values, credential)


_mask_json_secrets = config_text.mask_json_secrets
_quoted_value = config_text.quoted_value


class StreamRedactor:
    def __init__(self, forbidden, section, *, policy=None, limits=None, _embedded_depth=0,
                 _script_mode=False, budget, available_memory, credential_attribute):
        # The services of the role; an embedded script gets the same ones.
        self._budget, self._available_memory = budget, available_memory
        self._credential_attribute = credential_attribute
        self.limits = ConfigurationLimits() if limits is None else limits
        if type(self.limits) is not ConfigurationLimits:
            raise ValueError("invalid configuration limits")
        if policy is None:
            # Without a firmware identity the field policy of the newest tested FortiOS build applies.
            policy = config_fortios.default_policy(configuration=SimpleNamespace(FullConfigPolicy=FullConfigPolicy))
        if type(policy) is not FullConfigPolicy or policy.redaction_version != SECRET_CLASS_REDACTION_VERSION:
            raise ValueError('invalid full configuration policy')
        if type(_script_mode) is not bool:
            raise ValueError('invalid embedded script mode')
        self._embedded_depth = _embedded_depth
        self._script_mode = _script_mode
        self._operational_seen = False
        self.budget_refusal = None
        self.line_number, self._error_line = 0, None
        self.policy, self.record_count, self.edit_index = policy, 0, 0
        self.credential_count, self.unverified_count, self.unsupported_format_count = 0, 0, 0
        self.unverified_fields = OrderedDict()
        self.unverified_truncated = False
        self.forbidden, self.section = tuple(forbidden), section
        self.decoder = codecs.getincrementaldecoder('utf-8')('strict')
        self.maximum = self.limits.all_bytes if section == 'all' else self.limits.section_bytes
        self.result = ContentBuilder(self.maximum, forbidden, serialized_markers=False)
        self.hidden, self.stack, self.path = HiddenRecords(), [], []
        self.logical_bytes = self.physical_bytes = 0
        self.configured = self.refused = False
        self.started = self.header = self.closed = False
        self.count = self.raw_bytes = 0
        self.physical, self.pending = [], []
        self.quote, self.escaped, self.after_cr = None, False, False
        self.frame_first, self.frame_ended, self.frame_prompt = True, False, None
        self._sibling_fields = {path: (name, value) for path, name, value in
                                (policy.sibling_header_fields if policy else ())}
        self._sibling_output = []
        self._sibling_bytes = 0
        self._sibling_name = None
        self._sibling_name_count = self._sibling_value_count = 0
        self._credential_header_at = None

    def _failure(self, reason):
        line = (self.line_number or None) if reason == 'stream-incomplete' else self._error_line
        context = tuple(part[7:].decode() for part in self.path if part.startswith(b'config\0'))
        if line is None or not context:
            context = ()
        else:
            known = (any(path[:len(context)] == context for path in self.policy.public_edit_sections) or
                     any(path[:len(context)] == context for group in
                         (self.policy.public_fields, self.policy.secret_fields, self.policy.unverified_fields)
                         for path, field in group))
            if not known:
                context = ()
        return ConfigurationRedactionError(reason, line=line, context=context)

    def _embedded_cli(self, values):
        if values == ['']:
            return ''
        if len(values) != 1 or self._embedded_depth >= 2:
            return None
        nested = StreamRedactor(self.forbidden, 'all', policy=self.policy,
                                limits=self.limits, _embedded_depth=self._embedded_depth + 1, _script_mode=True,
                                budget=self._budget, available_memory=self._available_memory,
                                credential_attribute=self._credential_attribute)
        nested.credential_count = self.credential_count
        nested.frame_first = False
        try:
            nested.feed(values[0].encode('utf-8'))
            content, hidden, count = nested.finish()
            if not (nested.configured or nested._operational_seen):
                return None
            text = ''.join(line.decode('ascii') for line in content.lines())
            self.credential_count = nested.credential_count
            self.count += count
            return text
        except ConfigurationBudgetError:
            raise
        except ConfigurationRedactionError as exc:
            if exc.reason == 'capture-limit-exceeded':
                raise
            return None
        except ValueError:
            return None
        finally:
            nested.close()

    def _operational_cli(self, words):
        fixed = (('get', 'system', 'status'), ('get', 'system', 'performance', 'status'),
                 ('get', 'system', 'arp'), ('get', 'system', 'ha', 'status'), ('diagnose', 'sys', 'session', 'stat'),
                 ('diagnose', 'sys', 'session6', 'stat'), ('diagnose', 'sys', 'vd', 'list'),
                 ('diagnose', 'sys', 'cmdb', 'info'), ('diagnose', 'hardware', 'sysinfo', 'memory'),
                 ('diagnose', 'hardware', 'sysinfo', 'slab'), ('fnsysctl', 'date'))
        counted = {'top': 3, 'mpstat': 2, 'top-mem': 1, 'top-fd': 1}
        profile = ('cpumask', 'module', 'report', 'show', 'start', 'stop', 'sysmap')
        shell = {'ps': (0, 0), 'df': (0, 1), 'du': (1, 4)}
        canonical = ('diagnose' if words[0] == 'diag' else words[0], *words[1:])
        if words[0] == 'get':
            matches = [shape for shape in fixed if shape[0] == 'get' and len(shape) == len(words) and
                       all(word and literal.startswith(word) for word, literal in zip(words, shape))]
            if len(matches) == 1:
                canonical = matches[0]
        prefix, raw = None, False
        if canonical in fixed:
            prefix = len(words)
        elif (canonical[:2] == ('diagnose', 'sys') and len(words) >= 3 and canonical[2] in counted and
              len(words) <= 3 + counted[canonical[2]]):
            if all(re.fullmatch(r'[0-9]{1,10}', word) for word in words[3:]):
                prefix = 3
        elif canonical[:3] == ('diagnose', 'sys', 'profile') and len(words) == 4 and canonical[3] in profile:
            prefix = 4
        elif canonical[:4] == ('diagnose', 'sys', 'process', 'pidof') and len(words) == 5:
            if re.fullmatch(r'[A-Za-z0-9_./+-]{1,128}', words[4]):
                prefix = 4
        elif (canonical[:2] == ('diagnose', 'test') and len(words) == 5 and canonical[2] in ('application', 'app') and
              canonical[3] == 'hasync'):
            if re.fullmatch(r'[0-9]{1,10}', words[4]):
                prefix = 4
        elif canonical[0] == 'fnsysctl' and len(words) >= 2 and words[1] in shell:
            low, high = shell[words[1]]
            if low <= len(words) - 2 <= high and all(
                    len(word) <= 1024 and _SHELL_ARGUMENT.fullmatch(word) for word in words[2:]):
                prefix, raw = 2, True
        if prefix is None:
            return None, False
        if not _public_value(words[:prefix], self.forbidden):
            return None, False
        rendered, withheld = list(words[:prefix]), False
        for word in words[prefix:]:
            if _public_value((word,), self.forbidden):
                rendered.append(word if raw else _quoted_value(word))
            else:
                rendered.append(self._credential())
                withheld = True
        return ' '.join(rendered), withheld

    def _inline_header(self, values):
        if values == ['']:
            return '', False
        found = _HTTP_HEADER.fullmatch(values[0]) if len(values) == 1 and '\\' not in values[0] else None
        if found is None:
            return None, False
        name, space, value = found.groups()
        if not _credential_header(name) or not value.strip():
            return values[0], False
        scheme = _HTTP_AUTH_SCHEME.fullmatch(value) if name.lower() in _ft.HTTP_SCHEME_HEADERS else None
        return name + ':' + space + (scheme.group(1) if scheme else '') + self._credential(), True

    @property
    def _sibling_memory(self):
        return self._sibling_bytes + sys.getsizeof(self._sibling_output) + sys.getsizeof(self._sibling_name)

    def _sibling_add(self, item):
        size = sys.getsizeof(item)
        if isinstance(item, tuple):
            size += sum(sys.getsizeof(value) for value in item)
            size += sum(sys.getsizeof(value) for value in item[0])
            size += sum(sys.getsizeof(value) for value in item[2])
        self._sibling_bytes += size
        self._sibling_output.append(item)
        if self._sibling_memory > 1024*1024:
            raise ValueError('configuration header record exceeds safety cap')
        self._budget(self.result.memory_bytes + self.hidden.memory_bytes + self._sibling_memory + 2*1024*1024)

    def _sibling_flush(self):
        for item in self._sibling_output:
            if isinstance(item, str):
                self.result.add(item)
                continue
            context, field, values = item
            header, withheld = None, False
            if values == ['']:
                header = ''
            elif (self._sibling_name_count == self._sibling_value_count == 1 and
                  self._sibling_name is not None and len(values) == 1):
                prefix = self._sibling_name + ':'
                header, withheld = self._inline_header([prefix + values[0]])
                if header is not None:
                    header = header[len(prefix):]
            if header is None and (
                    (self._sibling_name_count == self._sibling_value_count == 1 and self._sibling_name is not None
                     and not _credential_header(self._sibling_name))
                    or (self._sibling_name_count == 0 and (context, field) in self.policy.inline_header_fields)):
                # The policy also accepts complete headers here, or a known public header uses another format.
                value, withheld = self._free_text(values)
            elif header is None:
                # The header name is missing, repeated or itself masked, or it is a credential header whose value
                # the header rule cannot read: the value may be a credential and is masked.
                value, withheld = self._credential(), True
            else:
                text, changed = self._mask_text(header)
                value, withheld = _quoted_value(text), withheld or changed
            self.result.add('    set ' + field + ' ' + value + '\n')
            if withheld:
                self.count += 1
        self._sibling_output.clear()
        self._sibling_bytes = 0
        self._sibling_name = None
        self._sibling_name_count = self._sibling_value_count = 0

    def _credential(self):
        self.credential_count += 1
        return '<REDACTED:credential#' + str(self.credential_count) + '>'

    def _mask_text(self, text, *, cli=False, headers=True, enc=None):
        """The secret-class values inside one published value masked, everything else as the device printed it.

        Private key bodies, crypt hashes, credential HTTP header values, the whole URL userinfo, secret query
        parameters, JSON secret members and known secrets of the target; with ``cli`` also ENC values and the value
        of a secret field on a ``set`` line of an embedded script or command list.  The lines of such a text keep
        their configuration context (``config`` opens one, ``end`` closes it; ``edit``/``next`` do not change it).
        Global and VDOM wrappers balance an ``end`` without adding to the policy path, so ``set name`` in an SNMP community block and a secret field of the policy in its own table (``set key``
        of TACACS+, NTP or RADIUS) are masked too.  Returns (text, masked).
        """
        changed = [False]
        contexts = []

        def mask():
            changed[0] = True
            return self._credential()

        def pem(match):
            if not match.group(3).strip():
                return match.group(0)
            return match.group(1) + mask() + match.group(4)

        def header(name, value):
            # name None: a line that continues the value of the header before it, masked whole
            if _PUBLISHED_MARKER.search(value):
                return value
            scheme = (_HTTP_AUTH_SCHEME.fullmatch(value) if name is not None and name.lower() in _ft.HTTP_SCHEME_HEADERS
                      else None)
            return (scheme.group(1) if scheme else '') + mask()

        def cli_line(line):
            spans = [match.span() for match in _CLI_WORD.finditer(line)]
            words = [line[start:end] for start, end in spans]
            positions = _cli_secret_positions(words, self.policy.secret_names)
            verb = words[0].lower() if words else ''
            if verb == 'config' and len(words) >= 2:
                context = ' '.join(word.lower() for word in words[1:])
                contexts.append(None if context in ('global', 'vdom') else context)
            elif verb == 'end' and len(words) == 1 and contexts:
                contexts.pop()
            elif verb == 'set' and len(words) >= 3 and re.fullmatch(self.policy.grammar, words[1]):
                item = (tuple(context for context in contexts if context is not None), words[1])
                if _snmp_credential(*item) or self.policy.secret(item):
                    # The whole value of a secret field of its context; an ENC prefix stays.
                    first = 3 if words[2].upper() == 'ENC' and len(words) > 3 else 2
                    if not all(_MARKER_TEXT.fullmatch(word) for word in words[first:]):
                        positions = {index for index in positions if index < first}
                        line = line[:spans[first][0]] + mask() + line[spans[-1][1]:]
                        spans, words = spans[:first], words[:first]
            for index in sorted(positions, reverse=True):
                if index < len(words) and not _MARKER_TEXT.fullmatch(words[index]):
                    start, end = spans[index]
                    line = line[:start] + mask() + line[end:]
            return line

        text = _PEM_BLOCK.sub(pem, text)
        text = _HASH_TOKEN.sub(lambda match: mask(), text)
        parts = _CLI_LINE_END.split(text)   # lines at even indexes, their line ends between them
        if cli:
            for index in range(0, len(parts), 2):
                parts[index] = cli_line(parts[index])
        if headers:
            parts[0::2] = mask_credential_headers(parts[0::2], header)[0]
        text = ''.join(parts)
        if cli if enc is None else enc:
            text = _ENC_VALUE.sub(lambda match: match.group(0) if _MARKER_TEXT.match(match.group(2))
                                  else match.group(1) + mask(), text)
        text = mask_url_userinfo(text, mask, keep=_published_userinfo)
        text = mask_webhook_path_secrets(text, mask)
        text = _URL_QUERY.sub(lambda match: match.group(1) + mask(), text)
        text = _mask_json_secrets(text, mask)
        text = mask_labeled_secret_values(text, mask)
        for secret in sorted({secret for secret in self.forbidden if secret}, key=len, reverse=True):
            if secret in text:
                text = re.sub(re.escape(secret), lambda match: mask(), text)
        return text, changed[0]

    def _free_text(self, values):
        """A value of a free format (scripts, command lists, HTTP text) that no structured rule reads: published as
        printed, with the secret-class values inside it masked.  Returns (rendered value, masked)."""
        rendered, masked = [], False
        for word in values:
            text, changed = self._mask_text(word, cli=True)
            rendered.append(_quoted_value(text))
            masked = masked or changed
        return ' '.join(rendered), masked

    def _public_words(self, values, field=''):
        """An ordinary value: every word as printed, with the secret-class values inside it masked.  The header rule
        applies to header fields (headers, http-headers, header-value) and to multi-line values: a single-line value of
        another field is a pattern or a selector (a persistence keyword), not a request header."""
        rendered, masked = [], False
        for word in values:
            # A multi-line value can carry command lines (a pasted script): their secret values are masked too.
            # ENC values of such lines too, as in a free-format value.
            # Its lines are text, not a selector: a credential header among them is masked, also when its value
            # continues on the next line.
            multi_line = '\n' in word
            text, changed = self._mask_text(word, cli=multi_line, headers='header' in field or multi_line,
                                            enc=multi_line)
            rendered.append(_quoted_value(text))
            masked = masked or changed
        return ' '.join(rendered), masked

    def summary(self):
        return {'credential_redactions': self.credential_count,
                'unverified_count': self.unverified_count,
                'unsupported_format_count': self.unsupported_format_count,
                'unverified_fields': list(self.unverified_fields),
                'unverified_truncated': self.unverified_truncated}

    def close(self):
        self.closed = True
        self.physical.clear()
        self.pending.clear()
        self.result.close()
        self.hidden = None
        self.stack.clear()
        self.path.clear()
        self.forbidden = ()
        self.decoder = None
        self.frame_prompt = None
        self._sibling_output.clear()
        self._sibling_name = None
        self._sibling_bytes = 0
        self._sibling_name_count = self._sibling_value_count = 0

    def feed(self, data):
        try:
            if self.closed or not isinstance(data, bytes):
                raise ValueError()
            self.raw_bytes += len(data)
            if self.raw_bytes > self.maximum:
                raise self._failure('capture-limit-exceeded')
            text = self.decoder.decode(data, final=False)
            if not text:
                return
            if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x85\u2028\u2029\ufffd]', text):
                raise ValueError()
            if self.after_cr and text.startswith('\n'):
                text = text[1:]
            self.after_cr = text.endswith('\r')
            text = text.replace('\r\n','\n').replace('\r','\n')
            parts = text.split('\n')
            for i,part in enumerate(parts):
                self.physical_bytes += len(part.encode())
                if self.physical_bytes > self.limits.physical_line_bytes:
                    raise self._failure('capture-limit-exceeded')
                self.physical.append(part)
                if i < len(parts)-1:
                    self._line()
                    self._error_line = None
        except ConfigurationBudgetError as exc:
            self.budget_refusal = str(exc)
            self.close()
            raise
        except ContentLimitError:
            failure = self._failure('capture-limit-exceeded')
            self.close()
            raise failure from None
        except ConfigurationRedactionError:
            self.close()
            raise
        except Exception:
            failure = self._failure('redaction-unverifiable')
            self.close()
            raise failure from None

    def _line(self):
        self.line_number += 1
        self._error_line = self.line_number
        line = ''.join(self.physical)
        self.physical.clear()
        self.physical_bytes = 0
        if self.frame_first:
            self.frame_first = False
            found = prompt.prefix(self.policy.platform).match(line)
            if found:
                self.frame_prompt = found.group(1).rstrip()
                line = line[len(found.group(1)):]
        if self.refused or (self.policy is not None and self.policy.platform == 'fortiadc' and not self.started and
                            not self.configured and not self.pending and self.quote is None and
                            _FORTIADC_REFUSAL.fullmatch(line.strip())):
            if self.frame_prompt and line.rstrip() == self.frame_prompt and not self.frame_ended:
                self.frame_ended = True
            elif line.strip() and (self.frame_ended or not _FORTIADC_REFUSAL.fullmatch(line.strip())):
                raise ValueError('redaction could not be verified; output withheld')
            self.refused = True
            return
        if self.quote is None and self.frame_prompt and line.rstrip() == self.frame_prompt:
            if self.stack or self.pending or not self.configured:
                raise ValueError('redaction could not be verified; output withheld')
            self.frame_ended = True
            return
        if self.frame_ended and line.strip():
            raise ValueError('redaction could not be verified; output withheld')
        if len(line.encode()) > self.limits.physical_line_bytes:
            raise self._failure('capture-limit-exceeded')
        self.logical_bytes += len(line.encode()) + 1
        if self.logical_bytes > self.limits.logical_record_bytes:
            raise self._failure('capture-limit-exceeded')
        self.pending.append(line)
        skip = -1
        for match in re.finditer(r"[\\'\"]", line):
            index, char = match.start(), match.group()
            if index == skip:
                skip = -1
                continue
            if char == chr(92) and self.quote != "'":
                skip = index+1
            elif self.quote:
                if char == self.quote:
                    self.quote = None
            elif char in ('"', "'"):
                self.quote = char
        if skip == len(line):
            raise ValueError()
        if self.quote is None:
            logical = '\n'.join(self.pending)
            self.pending.clear()
            self.logical_bytes = 0
            if '--More--' in logical:
                raise ValueError()
            self._record(logical)

    def _set(self, context, field, values, sibling):
        """One ``set`` line of the full profile: (rendered line, a value masked, deferred sibling header).

        Only the value of a secret class is masked (docs/security/secret-classes.md): a secret field of the policy,
        an SNMP community, an unlisted field named like a secret, ENC ciphertext, a crypt hash, a private key and a
        known secret of the target.  Every other field is published, also one the policy does not list (a newer
        firmware).  Embedded scripts and other free formats are published with the secret values inside masked.
        """
        item = (context, field)
        policy = self.policy
        if _snmp_credential(context, field) or policy.secret(item):
            if values == [''] and item in policy.empty_public_fields:
                # An empty value is no credential.
                return 'set ' + field + ' ""', False, None
            return 'set ' + field + ' ' + _masked_value(values, self._credential), True, None
        if self._credential_attribute(field, values):
            # Class credential-attribute (1.0.19): an attribute named like a credential that the policy publishes or
            # does not list; the same decision as project_released and the response chain.
            return 'set ' + field + ' ' + _masked_value(values, self._credential), True, None
        if values == ['']:
            return 'set ' + field + ' ""', False, None
        if (policy.platform == 'fortios' and field == 'script' and
                context in tuple(prefix + (name,) for prefix in ((), ('global',), ('vdom',))
                                 for name in ('system auto-script', 'system automation-action'))):
            # An embedded script masks its own secret values (also a known secret in place, not the whole script).
            script = self._embedded_cli(values)
            if script is not None:
                return 'set script ' + _quoted_value(script), False, None
            rendered, masked = self._free_text(values)
            return 'set script ' + rendered, masked, None
        if item in policy.unverified_fields and item not in policy.inline_header_fields and not (
                sibling and field == sibling[1]):
            # A field of a free or embedded format (custom-command, http-body, header values): a FortiOS command list
            # is redacted as configuration; any other text is published with the secret values inside masked.
            embedded = self._embedded_cli(values) if policy.platform == 'fortios' else None
            if embedded is not None:
                return 'set ' + field + ' ' + _quoted_value(embedded), False, None
            rendered, masked = self._free_text(values)
            return 'set ' + field + ' ' + rendered, masked, None
        if not _public_value(values, self.forbidden):
            return 'set ' + field + ' ' + _masked_value(values, self._credential), True, None
        if sibling and field == sibling[1]:
            return '', False, (context, field, values)
        # A header table the policy does not declare (a newer firmware): the value of an entry whose name is a
        # credential header (key "Authorization" before value) is masked.
        if field in _HEADER_NAME_FIELDS and len(values) == 1 and _credential_header(values[0]):
            self._credential_header_at = tuple(self.path)
        elif field in _HEADER_VALUE_FIELDS and self._credential_header_at == tuple(self.path):
            return 'set ' + field + ' ' + _masked_value(values, self._credential), True, None
        if item in policy.inline_header_fields:
            header, masked = self._inline_header(values)
            if header is not None:
                text, changed = self._mask_text(header)
                return 'set ' + field + ' ' + _quoted_value(text), masked or changed, None
            if len(values) > 1:
                # An unquoted header (Authorization: X) is one header split into words: judged as one text.
                text, masked = self._mask_text(' '.join(values))
                if masked:
                    return 'set ' + field + ' ' + _quoted_value(text), True, None
            rendered, masked = self._free_text(values)
            return 'set ' + field + ' ' + rendered, masked, None
        rendered, masked = self._public_words(values, field)
        return 'set ' + field + ' ' + rendered, masked, None

    def _record(self, line):
        result, hidden, stack, path = self.result, self.hidden, self.stack, self.path
        section = self.section
        if not line.strip():
            return
        if line.lstrip().startswith('#'):
            if self.started or '\n' in line or not self.policy.header(line.strip()):
                raise ValueError('redaction could not be verified; output withheld')
            result.add(line.strip() + '\n' if _public_value((line,), self.forbidden)
                       else '# ' + self._credential() + '\n')
            self.header = True
            return
        self.started = True
        try:
            words = shlex.split(line, comments=False, posix=True)
        except ValueError:
            raise ValueError('redaction could not be verified; output withheld') from None
        command = words[0]
        grammar = self.policy.grammar
        context = tuple(part[7:].decode() for part in path if part.startswith(b'config\0'))
        clean, withheld = None, False
        if command in ('config', 'edit', 'next', 'end'):
            self._sibling_flush()
        sibling = self._sibling_fields.get(context)
        deferred_header = None
        if sibling and command in ('set', 'unset') and len(words) >= 2:
            if words[1] == sibling[0]:
                self._sibling_name_count = min(2, self._sibling_name_count + 1)
                if (self._sibling_name_count == 1 and command == 'set' and len(words) == 3 and
                        not self.policy.secret((context, words[1])) and
                        _public_value(words[2:], self.forbidden) and re.fullmatch(_HTTP_TOKEN, words[2])):
                    self._sibling_name = words[2]
                else:
                    self._sibling_name = None
            elif words[1] == sibling[1]:
                self._sibling_value_count = min(2, self._sibling_value_count + 1)
        if (command == 'config' and self.policy.platform == 'fortios' and len(words) >= 4 and
                words[1:3] == ['rule', 'iotd']):
            if not (len(words) == 4 and context in ((), ('global',), ('vdom',)) and
                    0 < len(words[3]) <= 63 and words[3][0].isalnum() and
                    all(char.isalnum() or char in '_+().-' for char in words[3])):
                raise ValueError('redaction could not be verified; output withheld')
            if not stack and section not in ('all', 'rule iotd'):
                raise ValueError('configuration section scope mismatch; output withheld')
            self.configured = True
            stack.append('config')
            path.append(b'config\0rule iotd')
            if not _public_value(words[3:], self.forbidden):
                clean, withheld = 'config rule iotd ' + self._credential(), True
            else:
                clean = 'config rule iotd ' + _quoted_value(words[3])
        elif command == 'config' and len(words) >= 2 and all(
                re.fullmatch(grammar, w) for w in words[1:]):
            if words[1:] == ['vdom'] and not self.policy.allow_vdom:
                raise ValueError('config_platform_not_supported: VDOM configuration refused')
            if not stack and section != 'all' and ' '.join(words[1:]) != section:
                raise ValueError('configuration section scope mismatch; output withheld')
            self.configured = True
            stack.append('config')
            path.append(b'config\0' + ' '.join(words[1:]).encode())
            clean = ' '.join(words)
        elif command == 'edit' and len(words) == 2 and stack and stack[-1] == 'config':
            stack.append('edit')
            self.edit_index += 1
            path.append(b'edit\0' + str(self.edit_index).encode())
            # Object names are published in every table; the SNMP community is a field (set name), not the name.
            if not _public_value(words[1:], self.forbidden):
                clean, withheld = 'edit ' + self._credential(), True
            else:
                clean = 'edit ' + _quoted_value(words[1])
        elif command == 'next' and len(words) == 1 and stack and stack[-1] == 'edit':
            stack.pop()
            path.pop()
            clean = 'next'
        elif command == 'end' and len(words) == 1 and stack and stack[-1] == 'config':
            stack.pop()
            path.pop()
            clean = 'end'
        elif command in ('set', 'unset') and len(words) >= 2 and stack and re.fullmatch(
                grammar, words[1]):
            if command == 'unset' and len(words) == 2:
                clean = 'unset ' + words[1]
            elif command == 'set' and len(words) >= 3:
                clean, withheld, deferred_header = self._set(context, words[1], words[2:], sibling)

        if (clean is None and self._script_mode and self._embedded_depth > 0 and
                self.policy.platform == 'fortios' and not stack and not path):
            clean, withheld = self._operational_cli(words)
            if clean is not None:
                self._operational_seen = True
        if clean is None:
            raise ValueError('redaction could not be verified; output withheld')
        if withheld:
            self.count += 1
        output = ('    ' + clean if command in ('set', 'unset') else clean) + '\n'
        if deferred_header is not None:
            self._sibling_add(deferred_header)
        elif sibling and command in ('set', 'unset'):
            self._sibling_add(output)
        else:
            result.add(output)
        self.record_count += 1
        if self.record_count == 1 or self.record_count % 1024 == 0:
            self._budget(result.memory_bytes + hidden.memory_bytes + self._sibling_memory + 2*1024*1024)
            if self._available_memory() < 32*1024*1024:
                raise ValueError('configuration memory exhausted')

    def finish(self):
        try:
            if self.closed or not self.raw_bytes:
                raise self._failure('stream-incomplete')
            try:
                self.decoder.decode(b'', final=True)
            except UnicodeDecodeError:
                raise self._failure('stream-incomplete') from None
            if any(self.physical):
                self._line()
                self._error_line = None
            if self.pending or self.quote is not None or self.stack:
                raise self._failure('stream-incomplete')
            if self.refused:
                raise ConfigurationRefusedError()
            return self._finished()
        except (ConfigurationRedactionError, ConfigurationBudgetError, ConfigurationRefusedError):
            raise
        except ContentLimitError:
            raise self._failure('capture-limit-exceeded') from None
        except Exception:
            raise self._failure('redaction-unverifiable') from None
        finally:
            self.close()

    def _finished(self):
        if self.stack or not (self.configured or (self._script_mode and self._operational_seen)):
            raise ValueError('redaction could not be verified; output withheld')
        self._budget(self.result.memory_bytes + self.hidden.memory_bytes)
        return self.result.finish(), self.hidden, self.count
