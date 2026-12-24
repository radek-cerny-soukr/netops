from dataclasses import dataclass, replace
from collections import OrderedDict
import codecs
import os
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import zip_longest
from .config_buffers import CHUNK, Content, ContentBuilder, HiddenRecords, ChangedRecords, ContentLimitError
from netops_core.formats import ConfigurationBudgetError, ConfigurationRedactionError, ConfigurationRefusedError
import hashlib
import json
import hmac
import re
import secrets
import shlex
from netops_core import api, config_baseline as baseline, config_compare, config_snapshot, config_stream, credential_attributes, prompt
from netops_core import ssh as core_ssh  # noqa: F401  (OutputLimitError for snapshot consumers)
from netops_core.disclosure import config_text, config_history
from netops_core.secret_classes import (SECRET_CLASS_REDACTION_VERSION,
                                       mask_labeled_secret_values, mask_url_userinfo, mask_webhook_path_secrets)
from .config_limits import ConfigurationLimits, BASELINE_FILE_BYTES
import threading
import time

_KEY = secrets.token_bytes(32)
_LOCK = threading.RLock()
_SNAPSHOTS = OrderedDict()
_MAX_BYTES = 48000
_BYTE_BUDGET = 512 * 1024 * 1024
_ACTIVE_BUDGET = _BYTE_BUDGET
_ACTIVE_TARGET = None
_TARGET_BUDGET = _BYTE_BUDGET
_CAPTURE_LOCK = threading.Lock()
_HISTORY_STAGED_BYTES = ContextVar('configuration_history_staged_bytes', default=0)
# The texts a comparison diffs: None for the stored texts, or view(platform, identity, snapshot) -> Content.
_COMPARISON_VIEW = ContextVar('configuration_comparison_view', default=None)
_DIFFS = OrderedDict()
# Strict views (disclosure mode strict) of stored snapshots, by snapshot ID; held in the same budget.
_STRICT_VIEWS = OrderedDict()
_STRICT_VIEW_ENTRIES = 16
_TTL = 86400
PROFILE = 'fortios-minimal-4'
SECTIONS = frozenset(('system interface', 'firewall policy', 'firewall address',
                      'router static', 'vpn ipsec phase1-interface'))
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


_NO_HOST = type('NoHost', (), {'host': None})()


class _FortinetRules:
    """Functions and data of the Fortinet plugin under one capability prefix, read once through the plugin host.

    A name is looked up on first use and kept: the stream redactor calls these functions for every line. The
    functions are the plugin's own, so its errors (api.Unparsed, api.UnsupportedPlatform) are ValueError already."""

    def __init__(self, prefix):
        self._prefix = prefix

    def __getattr__(self, name):
        from . import plugin_host
        value = plugin_host.capability(self._prefix + name, 'fortios', services=_NO_HOST)
        setattr(self, name, value)
        return value


_ft = _FortinetRules('config_profile.')
_ft_compare = _FortinetRules('config_compare.')
_ft_store = _FortinetRules('config_store.')
_ft_history = _FortinetRules('config_history.')


def __getattr__(name):
    # The data the plugin owns, for the host group and for readers of this module.
    if name.lstrip('_') in ('SNMP_COMMUNITY_PATHS', 'PRIVATE_PEM', 'HTTP_SCHEME_HEADERS', 'CREDENTIAL_HASH'):
        return getattr(_ft, name.lstrip('_'))
    if name in ('_ADC_ARCHIVE_MAGIC', '_ADC_KEY_FILE', '_ADC_ARCHIVE_OVERHEAD'):
        return getattr(_ft_history, name.lstrip('_'))
    if name == 'FORTIADC_VISIBILITY_MISMATCH':
        return _ft_store.FORTIADC_VISIBILITY_MISMATCH
    if name == 'LINE_DIFF_PLATFORMS':
        return _line_diff_platforms()
    raise AttributeError(name)


def _plain(function, *args, **kwargs):
    """Call a plugin function; a policy refusal stays the plain ValueError of the role (the text is the same)."""
    try:
        return function(*args, **kwargs)
    except api.PolicyScopeError as exc:
        raise ValueError(str(exc)) from None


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
# A header name at the start of its line or after a prefix (a diagnostic "Warning: Proxy-Authorization: Basic ..."):
# the name follows no character of a name (a blank, "=", ">", "|", a bracket or a quote). A name is
# an HTTP token without "'" and "|": no header name holds them, and in a text they quote a header or separate one.
_HEADER_NAME_CHARS = config_text.HEADER_NAME_CHARS
_URL_QUERY = re.compile(r'(?i)([?&](?:token|apikey|api_key|access_token|sig|signature|password)=)([^&#\s"\']+)')
# A line of a free-format value: a line end, an escaped one (\r\n, \n) or %0a (the line end of a custom command).
_CLI_LINE_END = re.compile(r'(\r?\n|\\r\\n|\\n|%0[aA])')
_CLI_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s"\']+')


def _cli_secret_positions(words, secret_names):
    return _ft.cli_secret_positions(words, secret_names)


_ENC_VALUE = re.compile(r'(?<![\w-])(ENC[ \t]+)("[^"\r\n]*"|[^\s"]+)')
_MARKER_TEXT = config_text.MARKER_TEXT
# Preserve markers already published by Helper or FortiOS Admin (fortios_redact.SECRET) when masking the text again.
_PUBLISHED_MARKER = config_text.PUBLISHED_MARKER
_published_userinfo = config_text.published_userinfo


_SHELL_ARGUMENT = re.compile(r'[A-Za-z0-9_./+-]+|--?[A-Za-z0-9][A-Za-z0-9_-]*=[A-Za-z0-9_./+-]+')

def _public_value(values, forbidden):
    return _ft.public_value(values, forbidden)


def _masked_value(values, credential):
    return _ft.masked_value(values, credential)


def _credential_attribute(field, values):
    """Whether the value of a ``set`` line is masked by class credential-attribute (netops_core.credential_attributes):
    ``values`` the words without quotes; an ENC prefix is not part of the value, a placeholder never masked again."""
    if values and values[0] == 'ENC' and len(values) > 1:
        values = values[1:]
    if any(_MARKER_TEXT.fullmatch(value) for value in values):
        return False
    return credential_attributes.attribute_masked(field, list(values), fortinet=True)


_mask_json_secrets = config_text.mask_json_secrets


def _stored_words(rest):
    return _ft.stored_words(rest)


def project_released(text, platform, *, released=False):
    """Apply the credential-attribute rule to current records and renumber any later placeholders."""
    if released is not False or platform not in ('fortios', 'fortiadc') or type(text) is not str:
        raise ValueError('invalid configuration record')
    return _ft.project_released(text, platform, credential_attribute=_credential_attribute, released=released)

def response_content(content, secrets, *, profile=None):
    """The whole helper → proxy → worker chain, before and after terminal cleanup.

    content_sha256, total_bytes and the pages describe this text, so the same layers find nothing to
    change on a page; the worker still withholds a page that they change (page_changed_by_redaction).
    """
    if not isinstance(content, Content):
        raise ValueError('redaction could not be verified; output withheld')
    _budget(content.memory_bytes + 8*content.total)
    from .sanitize import redact_response
    secrets = tuple(secrets)
    original = content.page(0, content.total)[0]
    if profile is not None and profile == _version_module('ruckus_profile').RUCKUS_PROFILE:
        from .sanitize import ruckus_config_allowlist
        text = ruckus_config_allowlist(original, secrets)
    else:
        text = redact_response(original, secrets)
    if text == original:
        return content
    out = ContentBuilder(_BYTE_BUDGET, secrets, serialized_markers=False)
    try:
        for start in range(0, len(text), CHUNK):
            out.add(text[start:start + CHUNK])
        return out.finish()
    finally:
        out.close()


def _redaction_tag(response_secrets):
    return config_snapshot.redaction_tag(_KEY, response_secrets)


def snapshot_redaction_current(snapshot, response_secrets):
    return config_snapshot.snapshot_redaction_current(snapshot, response_secrets, key=_KEY,
                                                      response_content=response_content)


_quoted_value = config_text.quoted_value

def _snapshot_profile(profile, platform):
    if platform in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos'):
        # A record of redaction version 1 (allowlist) is never compared with or paged as version 2
        # (docs/security/redaction-versions.md): config_snapshot_redaction_changed, take a fresh capture or backup.
        adapter = _version_module(_VERSION_MODULES[platform][0])
        if type(profile) is str and profile in adapter.PREVIOUS_PROFILES:
            raise HistoryRedactionChanged(EARLIER_REDACTION_VERSION)
        if type(profile) is not str or profile != adapter.PROFILE:
            raise ValueError('invalid configuration profile')
        return
    if platform == 'exos':
        # Only the EXOS read profile (config_exos_adapter.PROFILE family); config_diff compares two of them.
        if type(profile) is not str or re.fullmatch(r'exos-full-1:[0-9a-f]{64}', profile) is None:
            raise ValueError('invalid configuration profile')
        return
    if platform == 'ruckus_unleashed':
        ruckus = _version_module('ruckus_profile')
        if profile not in (ruckus.RUCKUS_PROFILE, ruckus.LEGACY_PROFILE):
            raise ValueError('invalid configuration profile')
        return
    if platform in ('juniper_junos', 'juniper_junos_els'):
        # Only the exact Junos read profile (config_junos_adapter.PROFILE, junos config); no family pattern.
        from . import config_junos_adapter
        if type(profile) is not str or profile != config_junos_adapter.PROFILE:
            raise ValueError('invalid configuration profile')
        return
    if platform not in ('fortios', 'fortiadc'):
        raise ValueError('invalid configuration profile')
    from . import plugin_host
    plugin_host.plugin_call('config_profile.snapshot_profile', platform, dict(profile=profile, platform=platform))


# The adapter (or, for ExtremeXOS, also the redactor) module that may name the redaction version of a platform's
# configuration read (REDACTION_VERSION); the first one that names it wins, a platform that names none writes
# version 1 (docs/security/redaction-versions.md).
_VERSION_MODULES = {
    'exos': ('config_exos_adapter', 'config_exos'),
    'cisco_ios': ('config_cisco_ios_adapter',),
    'cisco_xe': ('config_cisco_xe_adapter',),
    'cisco_nxos': ('config_cisco_nxos_adapter',),
    'arista_eos': ('config_arista_eos_adapter',),
    'juniper_junos': ('config_junos_adapter',),
    'juniper_junos_els': ('config_junos_adapter',),
    'fabric_engine': ('config_fabric_engine_adapter',),
    'ruckus_unleashed': ('ruckus_profile',),
}


# The EXOS and Fabric Engine modules of _VERSION_MODULES are layers of the Extreme plugin (through the registry).
_XT_VERSION_LAYERS = {
    'config_exos': 'disclosure.config_exos',
    'config_exos_adapter': 'disclosure.config_exos_adapter',
    'config_fabric_engine_adapter': 'disclosure.config_fabric_engine_adapter',
}


def _version_module(name):
    """Fixed local adapters. Fortinet profiles use the plugin registry separately."""
    if name == 'config_arista_eos_adapter':
        import netops_helper.config_arista_eos_adapter as config_arista_eos_adapter
        return config_arista_eos_adapter
    if name == 'config_cisco_ios_adapter':
        import netops_helper.config_cisco_ios_adapter as config_cisco_ios_adapter
        return config_cisco_ios_adapter
    if name == 'config_cisco_nxos_adapter':
        import netops_helper.config_cisco_nxos_adapter as config_cisco_nxos_adapter
        return config_cisco_nxos_adapter
    if name == 'config_cisco_xe_adapter':
        import netops_helper.config_cisco_xe_adapter as config_cisco_xe_adapter
        return config_cisco_xe_adapter
    if name in _XT_VERSION_LAYERS:
        from . import plugin_host
        return plugin_host.xt_layer(_XT_VERSION_LAYERS[name])
    if name == 'config_junos_adapter':
        import netops_helper.config_junos_adapter as config_junos_adapter
        return config_junos_adapter
    if name == 'ruckus_profile':
        from . import plugin_host
        return plugin_host.ru_layer('read.ruckus_profile')
    return None


def profile_redaction_version(platform, profile):
    """The redaction version of a capture of this platform and redaction profile.

    FortiOS and FortiADC: a full profile of the secret-class scheme ('<platform>-full-3:') is version 2; the minimal
    profile and the full profiles of 1.0.17 are version 1. The Ruckus Unleashed allowlisted profile is version 1.
    Other profiles use the REDACTION_VERSION of their adapter or redactor module, else 1.
    """
    if platform in ('fortios', 'fortiadc'):
        return _ft.profile_redaction_version(platform, profile)
    if platform == 'ruckus_unleashed' and profile == _version_module('ruckus_profile').LEGACY_PROFILE:
        return 1
    for name in _VERSION_MODULES.get(platform, ()):
        try:
            module = _version_module(name)
        except ModuleNotFoundError as exc:
            if exc.name != __package__ + "." + name and not (
                    name in _XT_VERSION_LAYERS and str(exc.name).endswith("." + _XT_VERSION_LAYERS[name])):
                raise
            continue
        version = getattr(module, 'REDACTION_VERSION', None)
        if type(version) is int and version in (1, SECRET_CLASS_REDACTION_VERSION):
            return version
    return 1


REDACTION_VERSION_CHANGED = config_snapshot.REDACTION_VERSION_CHANGED
RedactionVersionChanged = config_snapshot.RedactionVersionChanged


def _prune():
    now = time.monotonic()
    for key in list(_SNAPSHOTS):
        if now - _SNAPSHOTS[key].created > _TTL:
            del _SNAPSHOTS[key]
    for pair in list(_DIFFS):
        if any(key not in _SNAPSHOTS for key in pair):
            del _DIFFS[pair]
    for key in list(_STRICT_VIEWS):
        if now - _STRICT_VIEWS[key].created > _TTL:
            del _STRICT_VIEWS[key]


def _budget(staged=0):
    staged += _HISTORY_STAGED_BYTES.get()
    with _LOCK:
        # Strict views are derived from the stored standard text and are computed again when needed: they yield
        # their memory (least recently used first) before an operation is refused.
        while not _within_budget(staged):
            pass


def _within_budget(staged):
    """True within both budgets; otherwise drop the least recently used strict view that counts against the
    exhausted budget and return False, or refuse when none is left. Called with _LOCK held."""
    retained = sum(s.memory_bytes for s in _SNAPSHOTS.values())
    retained += sum(t.memory_bytes + c.memory_bytes for t,c,i in _DIFFS.values())
    views = sum(v.memory_bytes for v in _STRICT_VIEWS.values())
    if retained + views + staged > min(_BYTE_BUDGET, _ACTIVE_BUDGET):
        if not _STRICT_VIEWS:
            raise ConfigurationBudgetError('configuration memory budget exhausted; output withheld')
        _STRICT_VIEWS.popitem(last=False)
        return False
    if _ACTIVE_TARGET is not None:
        target_retained = sum(s.memory_bytes for s in _SNAPSHOTS.values()
                              if s.scope[:3] == _ACTIVE_TARGET[:3])
        target_retained += sum(t.memory_bytes + c.memory_bytes for pair, (t,c,i) in _DIFFS.items()
                               if pair[0] in _SNAPSHOTS and
                               _SNAPSHOTS[pair[0]].scope[:3] == _ACTIVE_TARGET[:3])
        target_views = [identity for identity, v in _STRICT_VIEWS.items() if v.scope[:3] == _ACTIVE_TARGET[:3]]
        target_retained += sum(_STRICT_VIEWS[identity].memory_bytes for identity in target_views)
        if target_retained + staged > _TARGET_BUDGET:
            if not target_views:
                raise ConfigurationBudgetError('configuration memory budget exhausted for target; output withheld')
            del _STRICT_VIEWS[target_views[0]]
            return False
    return True

_available_memory = config_snapshot.available_memory
ConfigurationCaptureBusy = config_snapshot.ConfigurationCaptureBusy


@contextmanager
def capture(limits=None, *, target=None):
    limits = ConfigurationLimits() if limits is None else limits
    if type(limits) is not ConfigurationLimits:
        raise ValueError("invalid configuration limits")
    global _ACTIVE_BUDGET, _ACTIVE_TARGET, _TARGET_BUDGET
    if not _CAPTURE_LOCK.acquire(blocking=False):
        raise ConfigurationCaptureBusy('another configuration capture or comparison is active')
    try:
        with _LOCK:
            if target is not None:
                for identity in list(_SNAPSHOTS):
                    if _SNAPSHOTS[identity].scope[:3] == target[:3] and _SNAPSHOTS[identity].scope != target:
                        del _SNAPSHOTS[identity]
                for identity in list(_STRICT_VIEWS):
                    if _STRICT_VIEWS[identity].scope[:3] == target[:3] and _STRICT_VIEWS[identity].scope != target:
                        del _STRICT_VIEWS[identity]
            _prune()
        available = _available_memory()
        if available < 64*1024*1024:
            raise ValueError('insufficient memory for configuration capture')
        with _LOCK:
            retained = sum(s.memory_bytes for s in _SNAPSHOTS.values())
            retained += sum(t.memory_bytes+c.memory_bytes for t,c,i in _DIFFS.values())
            retained += sum(v.memory_bytes for v in _STRICT_VIEWS.values())
        _ACTIVE_BUDGET = min(_BYTE_BUDGET, retained + available - 64*1024*1024)
        _ACTIVE_TARGET, _TARGET_BUDGET = target, limits.memory_bytes
        _budget()
        yield
    finally:
        _ACTIVE_BUDGET = _BYTE_BUDGET
        _ACTIVE_TARGET, _TARGET_BUDGET = None, _BYTE_BUDGET
        _CAPTURE_LOCK.release()

content_digest = config_snapshot.content_digest

def read_command(section, include_all=False):
    if type(include_all) is not bool or not isinstance(section, str):
        raise ValueError('invalid configuration section')
    if section == 'all' and include_all:
        return 'show'
    if section in SECTIONS and not include_all:
        return 'show ' + section
    raise ValueError('invalid configuration section')

Snapshot = config_snapshot.Snapshot

def require(auth, platform, permission):
    if platform == 'exos':
        # EXOS: read, and compare (config_diff of two stored snapshots, verification) only together with read.
        if permission not in ('read', 'compare'):
            raise ValueError('config_platform_not_supported')
        if auth.ssh_platform != 'exos':
            raise ValueError('configuration platform is outside target policy')
        rights = auth.read_inventory.get('config_access', ())
        if 'read' not in rights or permission not in rights:
            raise ValueError('config access is not enabled for this target')
        auth.require_tcp_port(auth.port)
        return
    if platform in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos', 'ruckus_unleashed',
                    'juniper_junos', 'juniper_junos_els'):
        # Read and compare are allowed only for a target enrolled as exactly that platform.
        # Compare requires read access as well.
        if permission not in ('read', 'compare'):
            raise ValueError('config_platform_not_supported')
        if auth.ssh_platform != platform:
            raise ValueError('config_platform_not_supported: configuration platform is outside target policy')
        rights = auth.read_inventory.get('config_access', ())
        if 'read' not in rights or permission not in rights:
            raise ValueError('config access is not enabled for this target')
        auth.require_tcp_port(auth.port)
        return
    _plain(_ft.require, auth, platform, permission)

def require_single_vdom(status):
    return _ft.require_single_vdom(status)

def scope(auth, platform='fortios'):
    if platform == 'exos':
        if auth.ssh_platform != 'exos':
            raise ValueError('configuration platform is outside target policy')
    elif platform in ('cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos', 'ruckus_unleashed',
                      'juniper_junos', 'juniper_junos_els'):
        if auth.ssh_platform != platform:
            raise ValueError('configuration platform is outside target policy')
    else:
        _plain(_ft.check_scope, auth, platform)
    material = '\0'.join((auth.alias, auth.host, str(auth.port), auth.login,
                          auth.host_key_fingerprint, auth.credential_kind, auth.secret))
    return (hmac.digest(_KEY, material.encode(), 'sha256'), platform, 'running', auth.configuration_limits.identity())


class UnsupportedConfigurationFirmware(ValueError):
    def __init__(self, message, *, detected=(), supported=()):
        def numeric(record):
            return (type(record) is tuple and len(record) == 2 and
                    all(type(value) is str and len(value) <= 32 for value in record) and
                    re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', record[0]) is not None and
                    re.fullmatch(r'[0-9]{4,6}', record[1]) is not None)
        if (type(detected) is not tuple or type(supported) is not tuple or len(supported) > 16 or
                bool(detected) != bool(supported) or
                (detected and (not numeric(detected) or not all(numeric(record) for record in supported)))):
            raise ValueError('invalid configuration firmware details')
        self.detected, self.supported = detected, supported
        super().__init__(message)


class StreamRedactor:
    def __init__(self, forbidden, section, *, policy=None, limits=None, _embedded_depth=0,
                 _script_mode=False):
        self.limits = ConfigurationLimits() if limits is None else limits
        if type(self.limits) is not ConfigurationLimits:
            raise ValueError("invalid configuration limits")
        if policy is None:
            # Without a firmware identity the field policy of the newest tested FortiOS build applies.
            from . import plugin_host
            policy = plugin_host.plugin_call('config.default_policy', 'fortios', {})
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
                                limits=self.limits, _embedded_depth=self._embedded_depth + 1, _script_mode=True)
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
        _budget(self.result.memory_bytes + self.hidden.memory_bytes + self._sibling_memory + 2*1024*1024)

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
        if _credential_attribute(field, values):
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
            _budget(result.memory_bytes + hidden.memory_bytes + self._sibling_memory + 2*1024*1024)
            if _available_memory() < 32*1024*1024:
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
        _budget(self.result.memory_bytes + self.hidden.memory_bytes)
        return self.result.finish(), self.hidden, self.count

def bounded_consumer(consumer):
    # The role's own function: H/engine admits only a consumer that this module made (module and qualified name).
    inner = config_stream.bounded_consumer(consumer)

    def feed(data):
        inner(data)
    return feed


def redact(raw, forbidden, section, *, policy=None):
    return config_stream.redact(raw, forbidden, section, redactor=StreamRedactor, policy=policy)


def store(auth, text, hidden, count, section, firmware, *, platform='fortios', profile=PROFILE,
          include_defaults=False, metadata=None, response_secrets=None):
    _snapshot_profile(profile, platform)
    version = profile_redaction_version(platform, profile)
    if platform in ('fortios', 'fortiadc'):
        from . import plugin_host
        metadata = plugin_host.plugin_call('config_store.check_store', 'fortios', dict(
            profile=profile, hidden=hidden, include_defaults=include_defaults, metadata=metadata))
    else:
        metadata = config_compare.check_store(hidden, include_defaults, metadata)
    now = time.monotonic()
    target = scope(auth, platform)
    with _LOCK:
        for key in list(_SNAPSHOTS):
            if now - _SNAPSHOTS[key].created > _TTL:
                del _SNAPSHOTS[key]
        same = [key for key, value in _SNAPSHOTS.items() if value.scope[:3] == target[:3]]
        while len(same) >= 4:
            del _SNAPSHOTS[same.pop(0)]
        while len(_SNAPSHOTS) >= 16:
            _SNAPSHOTS.popitem(last=False)
        identity = 'cfg_' + secrets.token_hex(16)
        while identity in _SNAPSHOTS:
            identity = 'cfg_' + secrets.token_hex(16)
        _prune()
        snapshot = Snapshot(target, text, hidden, now, count, section, tuple(firmware), profile, include_defaults,
                            metadata, redaction_tag=None if response_secrets is None else _redaction_tag(response_secrets),
                            redaction_version=version)
        _budget(snapshot.memory_bytes)
        _SNAPSHOTS[identity] = snapshot
    return identity

INCOMPARABLE = config_stream.INCOMPARABLE

# config_diff of the ExtremeXOS, Cisco IOS, IOS XE, NX-OS, Arista EOS and FortiOS snapshots (minimal and full
# profiles), also used by FortiADC: a line diff along a
# shortest edit script (Myers 1986, greedy forward pass with a stored furthest-reaching trace), not a
# positional comparison, so one inserted line is one '+' line and a device-rewritten header line is one '-'/'+'
# pair without shifting the rest.  In the FortiOS minimal profile the hidden values stay outside the text
# (constant '<REDACTED>' markers; their changes are the secrets_changed records, computed apart from the text).
# In the FortiOS and FortiADC full profiles the hidden values are numbered '<REDACTED:credential#N>' markers (StreamRedactor
#._credential), and an added or removed hidden line renumbers every later marker; there (verification) the lines
# are matched with the marker number left out ('<REDACTED:credential>', only the marker is normalized, never a
# value) while the diff writes the real lines of each snapshot, numbers included.  So the full profile shows an
# added or removed hidden line, not a changed hidden value: it keeps no secrets_changed records (only the
# minimal profile reports a changed value).  The output builder keeps its serialized-marker check, so the
# redaction is unchanged.  The inputs are the stored
# snapshots (bounded by the configuration capture limits); the line tables and the trace are charged to the
# same configuration memory budget, and the edit script has fixed bounds: more than LINE_DIFF_MAX_EDITS
# changed lines between the common head and tail, or more than LINE_DIFF_MAX_WORK steps, refuses the diff
# with DiffLimitExceeded instead of running without bound.
# The platforms of the line diff: the Fortinet ones from the plugin (its one definition), the others of the role.
_OTHER_LINE_DIFF_PLATFORMS = frozenset(('exos', 'cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos',
                                        'ruckus_unleashed', 'juniper_junos', 'juniper_junos_els'))
_LINE_DIFF = []


def _line_diff_platforms():
    if not _LINE_DIFF:
        _LINE_DIFF.append(_OTHER_LINE_DIFF_PLATFORMS | _ft_store.LINE_DIFF_PLATFORMS)
    return _LINE_DIFF[0]


LINE_DIFF_MAX_EDITS = config_compare.LINE_DIFF_MAX_EDITS
LINE_DIFF_MAX_WORK = config_compare.LINE_DIFF_MAX_WORK
DIFF_LIMIT_EXCEEDED = config_compare.DIFF_LIMIT_EXCEEDED
DIFF_BUDGET_EXCEEDED = config_compare.DIFF_BUDGET_EXCEEDED


class DiffLimitExceeded(ValueError):
    """The line diff would exceed its fixed edit or work bound or the memory budget; nothing was cached."""

    def __init__(self, message=DIFF_LIMIT_EXCEEDED):
        super().__init__(message)


def _line_diff(left, right, out, changed, normalize_credentials=False):
    """The plugin supplies the comparison key only for numbered credential markers."""
    from . import plugin_host
    try:
        if normalize_credentials:
            plugin_host.plugin_call('config_compare.line_diff', 'fortios', dict(
                left=left, right=right, out=out, changed=changed, normalize_credentials=True, budget=_budget))
        else:
            config_compare.line_diff(left, right, out, changed, budget=_budget)
    except config_compare.DiffLimitExceeded as exc:
        raise DiffLimitExceeded(str(exc)) from None


# Comparability of two snapshots of the same scope (verification).  For the EXOS/IOS family the capture
# metadata also carries content summaries (unverified_count, credential_redactions, unsupported_format_count,
# unverified_fields, unverified_truncated, configuration_complete and the visibility_limitations they imply),
# which change with every added or removed hidden line; only the identity keys below take part, so such a
# change is a diff (a redacted marker line), not a false config_snapshot_incomparable.  Section, firmware,
# redaction profile (name and rule hash) and include_defaults still have to match. FortiADC also compares
# account visibility. FortiOS compares the whole metadata except that a full-profile pair ignores
# credential_redactions, which changes with every added or removed secret line (verification).
# The stored metadata itself is unchanged and is still
# returned per capture in base_capture/other_capture.
_IDENTITY_METADATA = frozenset(('config_scope', 'identity_scope_verified'))
_IDENTITY_METADATA_PLATFORMS = frozenset(('exos', 'cisco_ios', 'cisco_xe', 'cisco_nxos', 'arista_eos',
                                          'juniper_junos', 'juniper_junos_els'))


def _comparable_identity(snapshot, platform):
    if platform in ('fortios', 'fortiadc'):
        return _ft_compare.comparable_identity(snapshot, platform, _IDENTITY_METADATA, PROFILE)
    metadata = snapshot.metadata
    if platform in _IDENTITY_METADATA_PLATFORMS:
        metadata = tuple((key, value) for key, value in metadata if key in _IDENTITY_METADATA)
    identity = snapshot.section, snapshot.firmware, snapshot.profile, snapshot.include_defaults, metadata
    if platform in ('arista_eos', 'cisco_nxos', 'cisco_ios', 'cisco_xe'):
        normalized_comparison = 'comparison_view' in dict(snapshot.metadata)
        return (*identity, normalized_comparison)
    return identity


@contextmanager
def comparison_view(view):
    """Within the block, comparisons diff ``view(platform, identity, snapshot)`` (the strict views) instead of the
    stored texts; such a diff compares no hidden records (no changed records, no record order) and is not cached."""
    token = _COMPARISON_VIEW.set(view)
    try:
        yield
    finally:
        _COMPARISON_VIEW.reset(token)


def compare(auth, base, other, *, platform='fortios', with_metadata=False, admit=None, disk_only=False):
    approved = None
    if base == 'baseline':
        base, approved = load_baseline(auth, other, platform=platform)
    if not all(isinstance(i, str) and re.fullmatch('cfg_[0-9a-f]{32}', i) for i in (base, other)):
        raise ValueError('configuration snapshot not found or expired')
    with _LOCK:
        _prune()
        left = _comparison_snapshot(auth, base, platform, disk_only=disk_only)
        staged = left.memory_bytes if left is not None and left.historical and (disk_only or base not in _SNAPSHOTS) else 0
        right = _comparison_snapshot(auth, other, platform, staged=staged, disk_only=disk_only)
        pair = (left, right)
        if any(s is None for s in pair):
            raise ValueError('configuration snapshot not found or expired')
        if any(s.scope != scope(auth, platform) for s in pair):
            raise ValueError('configuration snapshot scope mismatch')
        if right.historical and (disk_only or other not in _SNAPSHOTS):
            staged += right.memory_bytes
    mark = _HISTORY_STAGED_BYTES.set(staged)
    try:
        return _compare_pair(auth, base, other, pair, platform, approved, with_metadata, admit)
    finally:
        _HISTORY_STAGED_BYTES.reset(mark)


def _compare_pair(auth, base, other, pair, platform, approved, with_metadata, admit):
    left, right = pair
    if left.redaction_version != right.redaction_version:
        # A record of another redaction version would show every newly returned line as a change.
        raise RedactionVersionChanged()
    if any('section_matches' in dict(snapshot.metadata) for snapshot in pair):
        raise ValueError(INCOMPARABLE)
    if admit is not None:
        # Apply the same session redaction guard as config_read to each snapshot.
        # it runs before the diff cache, so a cached diff never bypasses it.
        for snapshot in pair:
            admit(snapshot)
    left_identity = _comparable_identity(left, platform)
    right_identity = _comparable_identity(right, platform)
    if left_identity != right_identity:
        if platform == 'fortiadc' and left_identity[-1] != right_identity[-1]:
            raise ValueError(_ft_store.FORTIADC_VISIBILITY_MISMATCH)
        raise ValueError(INCOMPARABLE)
    metadata = {}
    if with_metadata and left.profile != PROFILE:
        metadata = {name: {
            'capture_complete': True, 'section': snapshot.section,
            'firmware': dict(zip(('model', 'version', 'build'), snapshot.firmware)),
            'redaction_profile': snapshot.profile, 'redaction_version': snapshot.redaction_version,
            'include_defaults': snapshot.include_defaults, **snapshot_metadata(snapshot),
        } for name, snapshot in (('base_capture', left), ('other_capture', right))}
    if with_metadata:
        # Both records have this version (checked above); config_diff and config_drift name it.
        metadata['redaction_version'] = left.redaction_version
    view = _COMPARISON_VIEW.get()
    # A comparison of views compares only what the views show: the hidden records stay out of it.
    compare_hidden = approved is None and not (left.historical or right.historical) and view is None
    cached = compare_hidden
    if cached and (base,other) in _DIFFS:
        value = _DIFFS[base,other]
        return (*value, metadata) if with_metadata else value
    if approved is not None:
        metadata.update(baseline_snapshot=base, baseline_approved_at=approved)
    if not compare_hidden:
        metadata['hidden_lines_compared'] = False
    changed = ChangedRecords()
    left_hidden = left.hidden if compare_hidden else HiddenRecords()
    right_hidden = right.hidden if compare_hidden else HiddenRecords()
    for key, value in left_hidden.records():
        if right_hidden.get(key) != value:
            changed.add(key)
    for key, value in right_hidden.records():
        if left_hidden.get(key) is None:
            changed.add(key)
    left_text, right_text = ((left.text, right.text) if view is None else
                             (view(platform, base, left), view(platform, other, right)))
    out = ContentBuilder(512*1024*1024, serialized_markers=left.profile == PROFILE)
    equal = left_text == right_text
    order_changed = left_hidden.order.digest() != right_hidden.order.digest()
    if not equal and (platform in _OTHER_LINE_DIFF_PLATFORMS or platform in _line_diff_platforms()):
        try:
            _line_diff(left_text, right_text, out, changed,
                       normalize_credentials=platform in ('fortios', 'fortiadc') and left.profile != PROFILE)
        except ConfigurationBudgetError:
            # The line tables, trace or output of the new diff path exceed the memory budget (verification):
            # the same controlled refusal code as the edit bound, not an internal error.
            out.close()
            raise DiffLimitExceeded(DIFF_BUDGET_EXCEEDED) from None
        except BaseException:
            out.close()
            raise
    elif not equal:
        wrote = False
        for before,after in zip_longest(left_text.lines(), right_text.lines()):
            if before == after:
                continue
            if not wrote:
                out.add(b'--- base\n+++ other\n')
                wrote = True
            if before is not None:
                out.add(b'-'+before)
            if after is not None:
                out.add(b'+'+after)
            _budget(out.memory_bytes + changed.memory_bytes)
    elif order_changed:
        out.add('record order changed\n')
    value = (response_content(out.finish(), auth.secrets, profile=left.profile), changed,
             equal and not len(changed) and not order_changed)
    _budget(value[0].memory_bytes + changed.memory_bytes)
    with _LOCK:
        if cached:
            _DIFFS[base,other] = value
    return (*value, metadata) if with_metadata else value

def page_arguments(offset, limit):
    if type(offset) is not int or not 0 <= offset <= 1073741824 or type(limit) is not int or not 1 <= limit <= 48000:
        raise ValueError('invalid configuration page')
    return offset, limit

_capture_metadata = config_compare.capture_metadata


snapshot_metadata = config_compare.snapshot_metadata


def _scoped_snapshot(auth, identity, section, platform):
    if not isinstance(identity, str) or not re.fullmatch('cfg_[0-9a-f]{32}', identity):
        raise ValueError('configuration snapshot not found or expired')
    with _LOCK:
        value = _comparison_snapshot(auth, identity, platform)
        if value is None:
            raise ValueError('configuration snapshot not found or expired')
        if value.scope != scope(auth, platform) or value.section != section:
            raise ValueError('configuration snapshot scope mismatch')
        return value


def get_snapshot(auth, identity, section, *, platform='fortios', profile=PROFILE):
    _snapshot_profile(profile, platform)
    value = _scoped_snapshot(auth, identity, section, platform)
    if value.profile != profile:
        raise ValueError('configuration snapshot scope mismatch')
    return value


def get_full_snapshot(auth, identity, section, *, platform, include_defaults):
    value = _scoped_snapshot(auth, identity, section, platform)
    _snapshot_profile(value.profile, platform)
    return config_compare.check_full_snapshot(value, include_defaults, PROFILE)

def payload(text, offset=0, limit=48000):
    """One page; a page that is not the last ends after its last line feed, if it has one.

    Response redaction judges whole lines, so a page cut inside a line could be rewritten after its
    hash was computed; whole-line pages keep content_sha256 and the sizes true for the joined pages.
    """
    page_arguments(offset, limit)
    if isinstance(text, Content):
        page, end = text.page(offset, limit)
        total, sha = text.total, text.sha256
        cut = page.rfind('\n') if end < total else -1
        if cut >= 0:
            page, end = page[:cut + 1], offset + cut + 1
    else:
        data = text.encode()
        if offset > len(data):
            raise ValueError('configuration page offset is beyond completed content')
        end = min(len(data), offset + limit)
        cut = data.rfind(b'\n', offset, end) if end < len(data) else -1
        if cut >= 0:
            end = cut + 1
        page = data[offset:end].decode('utf-8')
        total, sha = len(data), hashlib.sha256(data).hexdigest()
    return {'untrusted_device_output': page, 'content_sha256': sha,
            'total_bytes': total, 'returned_bytes': end-offset,
            'offset': offset, 'next_offset': end if end < total else None}


filter_arguments = config_compare.filter_arguments


def filter_digest(snapshot_id, contains, context, view=None):
    """The filter fingerprint; a filter of the strict view (``view`` ``strict``) has its own."""
    return config_compare.filter_digest(_KEY, snapshot_id, contains, context, view)


def filtered_content(text, contains, context, serialized_markers=True, secrets=(), *, profile=None):
    return config_compare.filtered_content(
        text, contains, context, serialized_markers, secrets, profile=profile, budget=_budget,
        respond=lambda content, secrets, profile: response_content(content, secrets, profile=profile),
        byte_budget=_BYTE_BUDGET)


def filtered_snapshot(lookup, identity, contains, context, offset, secrets=()):
    with _LOCK:
        snapshot = lookup()
        if contains is None:
            return snapshot.text, 0, None
        fingerprint = filter_digest(identity, contains, context)
        if snapshot.filtered is not None and snapshot.filtered[0] == fingerprint:
            return snapshot.filtered[1:]
        if offset:
            raise ValueError('configuration filtered view expired; restart at offset 0')
        baseline = replace(snapshot, filtered=None)
        _SNAPSHOTS[identity] = baseline
    snapshot = None
    text, total, matched = filtered_content(baseline.text, contains, context, baseline.profile == PROFILE, secrets,
                                           profile=baseline.profile)
    with _LOCK:
        if _SNAPSHOTS.get(identity) is not baseline or time.monotonic() - baseline.created > _TTL:
            raise ValueError('configuration snapshot not found or expired')
        _budget(text.memory_bytes)
        _SNAPSHOTS[identity] = replace(baseline, filtered=(fingerprint, text, total, matched))
    return text, total, matched


def discard_snapshot(identity):
    with _LOCK:
        _SNAPSHOTS.pop(identity, None)
        _STRICT_VIEWS.pop(identity, None)
        _prune()


StrictView = config_compare.StrictView
strict_content = config_compare.strict_content


def get_strict_view(auth, identity, platform, source_sha256, layer):
    """The stored strict view of a snapshot of this target, while it is the view of that standard text."""
    with _LOCK:
        _prune()
        view = _STRICT_VIEWS.get(identity)
        if (view is None or view.scope != scope(auth, platform) or view.layer != layer or
                not hmac.compare_digest(view.source_sha256, source_sha256)):
            return None
        _STRICT_VIEWS.move_to_end(identity)
        return view


def put_strict_view(auth, identity, platform, source_sha256, layer, projected_text: str, fields):
    """Redact and store the projected text in the snapshot budget and return its strict view."""
    _budget(8 * len(projected_text))
    text = response_content(strict_content(projected_text), auth.redaction_secrets)
    view = StrictView(scope(auth, platform), time.monotonic(), source_sha256, layer, text,
                      tuple(sorted(fields.items())))
    with _LOCK:
        _STRICT_VIEWS.pop(identity, None)
        _prune()
        while len(_STRICT_VIEWS) >= _STRICT_VIEW_ENTRIES:
            _STRICT_VIEWS.popitem(last=False)
        _budget(view.memory_bytes)
        _STRICT_VIEWS[identity] = view
    return view


def filtered_strict_view(identity, view, contains, context, offset, secrets=()):
    """(text, total lines, matched lines) of the strict view filtered like ``filtered_snapshot``."""
    if contains is None:
        return view.text, 0, None
    fingerprint = filter_digest(identity, contains, context, 'strict')
    if view.filtered is not None and view.filtered[0] == fingerprint:
        return view.filtered[1:]
    if offset:
        raise ValueError('configuration filtered view expired; restart at offset 0')
    text, total, matched = filtered_content(view.text, contains, context, False, secrets)
    with _LOCK:
        if _STRICT_VIEWS.get(identity) is view:
            _budget(text.memory_bytes)
            if _STRICT_VIEWS.get(identity) is view:
                _STRICT_VIEWS[identity] = replace(view, filtered=(fingerprint, text, total, matched))
    return text, total, matched


# Durable baselines and the configuration history. The files, their names and their checks are the Core's
# (`config_baseline`). Shared retention and comparison use Core. The Fortinet plugin supplies
# the encrypted archive policy. The locks, snapshot cache, memory budget and dispatchers stay here.
ConfigurationBaselineError = baseline.ConfigurationBaselineError
HistoryRedactionChanged = baseline.HistoryRedactionChanged
EARLIER_REDACTION_VERSION = baseline.EARLIER_REDACTION_VERSION


class _RetentionBlocked(ConfigurationBaselineError):
    """The configuration archive is full of captures that retention must keep or cannot read."""

    def __init__(self, unavailable_count):
        super().__init__('archive capacity is occupied by protected or unreadable captures')
        self.unavailable_count = unavailable_count


_baseline_directory = baseline.baseline_directory
_private_directory = baseline.private_directory
_baseline_target = baseline.baseline_target
_UTC_FORMAT = baseline.UTC_FORMAT
_UTC_PATTERN = baseline.UTC_PATTERN
_DISCLOSURE_MODES = baseline.DISCLOSURE_MODES
_STRICT_LAYER = baseline.STRICT_LAYER
_DISCLOSURE_SUFFIX = baseline.DISCLOSURE_SUFFIX
_DISCLOSURE_NAME = baseline.DISCLOSURE_NAME
_DISCLOSURE_KEYS = baseline.DISCLOSURE_KEYS
_BASELINE_APPROVAL_KEYS = baseline.BASELINE_APPROVAL_KEYS
_DISCLOSURE_BYTES = baseline.DISCLOSURE_BYTES
_HISTORY_STEM = baseline.HISTORY_STEM
_HISTORY_NAME = baseline.HISTORY_NAME
_HISTORY_COUNT = baseline.HISTORY_COUNT
_BACKUP_DAYS = baseline.BACKUP_DAYS
_BACKUP_COUNT = baseline.BACKUP_COUNT
_HISTORY_BYTES = baseline.HISTORY_BYTES
# Set by config_backup before the first device contact; retained with the backup record.
_BACKUP_STARTED = ContextVar('netops_backup_started_at', default=None)
utc_now = baseline.utc_now
_baseline_disclosure_stem = baseline.baseline_disclosure_stem
_check_baseline_approval = baseline.check_baseline_approval
_disclosure_path = baseline.disclosure_path
_write_disclosure = baseline.write_disclosure


def _baseline_safe(snapshot, auth):
    baseline.baseline_safe(snapshot, auth, response_content)


@contextmanager
def backup_started():
    """Record when a backup capture starts, before the adapter opens a device session."""
    token = _BACKUP_STARTED.set(utc_now())
    try:
        yield
    finally:
        _BACKUP_STARTED.reset(token)


def _encode_saved_snapshot(snapshot, target, identity, approved, *, origin=None, started=None):
    return baseline.encode_saved_snapshot(snapshot, target, identity, approved, budget=_budget,
                                          snapshot_metadata=snapshot_metadata, file_limit=BASELINE_FILE_BYTES,
                                          origin=origin, started=started)


def _saved_snapshot_limit(auth):
    return baseline.saved_snapshot_limit(auth, BASELINE_FILE_BYTES)


def _locked_baseline_directory(*, shared=False):
    return baseline.locked_baseline_directory(baseline.baseline_directory(), shared=shared)


def _publish_baseline(target, data, approval):
    baseline.publish_baseline(baseline.baseline_directory(), target, data, approval, BASELINE_FILE_BYTES)


def _capture_disclosure(auth):
    """The metadata of a backup captured in strict mode; None in standard mode."""
    from netops_core import disclosure_strict
    from . import disclosure

    return baseline.capture_disclosure(disclosure.mode(auth.alias), disclosure_strict.strict_layer())


def _read_disclosure(path, stem, keys, dir_fd):
    from .history.store import _strict_json

    return baseline.read_disclosure(path, stem, keys, dir_fd, _strict_json)


def _read_capture_disclosure(path, identity, dir_fd):
    from .history.store import _strict_json

    return baseline.read_capture_disclosure(path, identity, dir_fd, _strict_json)


def _history_services(*, fortinet=True):
    """Use the same locks, snapshots and budget for all storage backends."""
    from . import engine
    from .history import store

    common = dict(
        lock=_LOCK, snapshots=_SNAPSHOTS, ttl=_TTL, key=_KEY,
        baseline_file_bytes=BASELINE_FILE_BYTES, store=store, require=require, scoped_snapshot=_scoped_snapshot,
        prune=_prune, budget=_budget, scope=scope, comparable_identity=_comparable_identity,
        snapshot_metadata=snapshot_metadata, response_content=response_content, strict_json=store._strict_json,
        decode_saved_snapshot=_decode_saved_snapshot, capture_disclosure=_capture_disclosure,
        backup_start_time=_BACKUP_STARTED.get, shared_capacity=_shared_capacity, retention_blocked=_RetentionBlocked,
        retention_info=_retention_info, retention_comparison=_retention_comparison,
        remove_orphan_disclosures=_remove_orphan_disclosures, active_read_budget=engine._active_read_budget,
        backup_info=BackupInfo)
    if not fortinet:
        return config_history.Services(**common)

    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from . import plugin_host

    return _ft_history.Services(
        **common, aesgcm=AESGCM, invalid_tag=InvalidTag, fortinet_full_content_metadata=_ft_compare.FULL_CONTENT_METADATA,
        fortiadc_full_capture_complete=plugin_host.read_catalogue().adc_full_capture_complete,
        fortios_policy_for=lambda firmware, **options: plugin_host.plugin_call(
            'config.policy_for', 'fortios', dict(firmware=firmware, **options)),
        fortiadc_policy_for=lambda firmware: plugin_host.plugin_call(
            'config.policy_for', 'fortiadc', dict(firmware=firmware)),
        profile_redaction_version=profile_redaction_version, project_released=project_released,
        secret_class_redaction_version=SECRET_CLASS_REDACTION_VERSION)


def _history(operation, **request):
    """Only Fortinet records use plugin operations and archive services."""
    if request.get('platform', 'fortios') not in ('fortios', 'fortiadc'):
        return getattr(config_history, operation)(_history_services(fortinet=False), **request)
    from . import plugin_host

    return plugin_host.plugin_call('config_history.' + operation, 'fortios', request, services=_history_services())


def approve_baseline(auth, identity, section, expected_sha256, *, platform='fortios', strict_view=None):
    """Explicit approval of an existing completed, unfiltered capture; no device writes."""
    return _history('approve_baseline', auth=auth, identity=identity, section=section,
                    expected_sha256=expected_sha256, platform=platform, strict_view=strict_view)


def _read_saved_bytes(path, auth, staged, key, dir_fd):
    if key is None:
        return config_history.read_saved_bytes(_history_services(fortinet=False), path, auth, staged, key, dir_fd)
    return _history('read_saved_bytes', path=path, auth=auth, staged=staged, key=key, dir_fd=dir_fd)


def _decode_saved_snapshot(path, target, auth, platform, *, staged=0, key=None, dir_fd=None, history=False, raw=None):
    from .history.store import _strict_json

    if raw is None:
        raw = _read_saved_bytes(path, auth, staged, key, dir_fd)
    if key is not None:
        raw = _history('decrypt_archive', raw=raw, key=key)
    record = _strict_json(raw)
    version = record.get('version') if type(record) is dict else None
    origin = 'read'
    extra_keys = set()
    if type(version) is int and version == 2:
        extra_keys = {'origin'}
        if not history:
            # Older baseline writers included the approval in the record itself.
            extra_keys.update(_BASELINE_APPROVAL_KEYS)
        origin = record.get('origin')
        if origin not in ('read', 'backup'):
            raise ValueError()
        if 'started_at' in record:
            # Backups written before the start time was kept stay readable without it.
            started = record['started_at']
            if (not history or origin != 'backup' or type(started) is not str or _UTC_PATTERN.fullmatch(started) is None
                    or type(record.get('approved_at')) is not str or started > record['approved_at']):
                raise ValueError()
            time.strptime(started, _UTC_FORMAT)
            extra_keys.add('started_at')
    elif type(version) is not int or version != 1:
        raise ValueError()
    if type(record) is dict and 'redaction_version' in record:
        # docs/security/redaction-versions.md: records written from 1.0.18 on name their redaction version.
        extra_keys = extra_keys | {'redaction_version'}
        redaction_version = record['redaction_version']
        if type(redaction_version) is not int or redaction_version not in (1, SECRET_CLASS_REDACTION_VERSION):
            raise ValueError()
    else:
        redaction_version = 1
    if (type(record) is not dict or set(record) != {
            'version', 'target', 'snapshot_id', 'approved_at', 'section', 'firmware', 'profile',
            'include_defaults', 'metadata', 'redacted_count', 'content_sha256', 'text'} | extra_keys or
            record['target'] != target or type(record['section']) is not str or
            type(record['include_defaults']) is not bool or
            type(record['snapshot_id']) is not str or re.fullmatch('cfg_[0-9a-f]{32}', record['snapshot_id']) is None or
            type(record['approved_at']) is not str or
            re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', record['approved_at']) is None or
            type(record['firmware']) is not list or
            type(record['redacted_count']) is not int or record['redacted_count'] < 0 or
            type(record['text']) is not str):
        raise ValueError()
    if not history:
        if version == 2:
            _check_baseline_approval(record, record['content_sha256'])
        else:
            approval = _read_disclosure(path, _baseline_disclosure_stem(target, raw),
                                        _BASELINE_APPROVAL_KEYS | {'origin'}, dir_fd)
            if approval is None:
                record.update(approved_view=dict(disclosure='standard', strict_layer=None),
                              baseline_sha256=record['content_sha256'])
            else:
                origin = approval['origin']
                if origin not in ('read', 'backup'):
                    raise ValueError()
                _check_baseline_approval(approval, record['content_sha256'])
                record.update((field, approval[field]) for field in _BASELINE_APPROVAL_KEYS)
    _snapshot_profile(record['profile'], platform)
    if history:
        time.strptime(record['approved_at'], '%Y-%m-%dT%H:%M:%SZ')
    if platform == 'exos' and origin == 'backup':
        from . import plugin_host
        config_exos_adapter = plugin_host.xt_layer("disclosure.config_exos_adapter")

        if record['profile'] != config_exos_adapter.PROFILE or not config_exos_adapter.firmware_record(tuple(record['firmware'])):
            raise ValueError()
    if platform in ('cisco_ios', 'cisco_xe'):
        # startup stores image family (and XE train) in addition to the public firmware fields.
        # Validate with the same authority as cached config_read; optional fields may be None.
        from . import config_cisco_ios_adapter, config_cisco_xe_adapter
        adapter = config_cisco_ios_adapter if platform == 'cisco_ios' else config_cisco_xe_adapter
        if not adapter.firmware_record(tuple(record['firmware'])):
            raise ValueError()
    elif (not 2 <= len(record['firmware']) <= 3 or
          any(type(v) is not str or len(v) > 256 for v in record['firmware'])):
        raise ValueError()
    profile = record['profile']
    if platform == 'ruckus_unleashed' and profile_redaction_version(platform, profile) != redaction_version:
        # The profile names the scheme that wrote the text; a record whose version field says otherwise is not read.
        raise ValueError()
    if platform in ('fortios', 'fortiadc'):
        _history('check_policy', platform=platform, record=record, redaction_version=redaction_version,
                 origin=origin, key=key)
    metadata = _capture_metadata(record['metadata'] if record['profile'] != PROFILE else None)
    if origin == 'backup' and (record['section'] != 'all' or record['profile'] == PROFILE or not metadata or
                               record['include_defaults'] != (platform == 'fortiadc') or
                               dict(metadata).get('comparison_view', 'running') != 'running'):
        raise ValueError()
    maximum = auth.configuration_limits.all_bytes if record['section'] == 'all' else auth.configuration_limits.section_bytes
    builder = ContentBuilder(maximum, serialized_markers=False)
    try:
        builder.add(record['text'])
        content = builder.finish()
    finally:
        builder.close()
    if content.sha256 != record['content_sha256']:
        raise ValueError()
    redacted_count = record['redacted_count']
    projection = None
    if platform in ('fortios', 'fortiadc'):
        projection = _history('read_projection', platform=platform, redaction_version=redaction_version)
    if projection is None and platform in ('juniper_junos', 'juniper_junos_els'):
        from . import config_junos_adapter
        if record['profile'] == config_junos_adapter.PROFILE:
            projection = config_junos_adapter.project_credential_attributes
    if projection is not None:
        text, withheld, masks = projection(record['text'])
        if masks:
            builder = ContentBuilder(maximum, serialized_markers=False)
            try:
                builder.add(text)
                content = builder.finish()
            finally:
                builder.close()
            redacted_count += withheld
            counted = {key: list(value) if type(value) is tuple else value for key, value in metadata}
            if 'credential_redactions' in counted:
                counted['credential_redactions'] += masks
                metadata = _capture_metadata(counted)
    loaded = Snapshot(scope(auth, platform), content, HiddenRecords(), time.monotonic(),
                      redacted_count, record['section'], tuple(record['firmware']),
                      profile, record['include_defaults'], metadata, historical=True,
                      origin=origin, captured_at=record['approved_at'], started_at=record.get('started_at'),
                      redaction_version=redaction_version,
                      disclosure_at_capture=_read_capture_disclosure(path, record['snapshot_id'], dir_fd)
                      if history and origin == 'backup' else 'standard' if history else None)
    _baseline_safe(loaded, auth)
    return record, loaded


def load_baseline(auth, other, *, platform='fortios'):
    """Load the latest approval into the bounded cache, bound to today's authenticated target."""
    return _history('load_baseline', auth=auth, other=other, platform=platform)


def fortiadc_history_enabled(auth):
    from . import plugin_host

    return plugin_host.plugin_call('config_history.fortiadc_history_enabled', 'fortiadc', dict(auth=auth))


def _fortiadc_archive_key():
    from . import plugin_host

    return plugin_host.plugin_call('config_history.fortiadc_archive_key', 'fortiadc', {})


def _history_directory(auth, platform):
    return _history('history_directory', auth=auth, platform=platform)


def _history_shape(snapshot, *, legacy_fortiadc=False, profile=None):
    if snapshot.scope[1] not in ('fortios', 'fortiadc'):
        return config_history.history_shape(_history_services(fortinet=False), snapshot, profile=profile)
    return _history('history_shape', snapshot=snapshot, legacy_fortiadc=legacy_fortiadc, profile=profile)


def retain_history(auth, identity, section, *, platform='fortios', origin='read'):
    """Retain completed redacted text and return IDs for comparisons of the same capture scope."""
    return _history('retain_history', auth=auth, identity=identity, section=section, platform=platform,
                    origin=origin)


def retain_backup(auth, identity, section, *, platform):
    try:
        return retain_history(auth, identity, section, platform=platform, origin='backup')
    finally:
        discard_snapshot(identity)


@contextmanager
def _shared_capacity():
    """Hold the budget lock while measuring, staging, and pruning either tree."""
    from .history import store

    if store.history_root() is None:
        yield None
        return
    with store.global_lock() as root:
        store._check_store(root, create=True)
        yield root


@dataclass(frozen=True)
class _RetentionInfo:
    captured: str
    origin: str
    comparison: bytes
    complete_content: tuple | None


# Only publication uses these summaries. Readers always authenticate and decode the archive.
# Keep neither the text nor credentials, and bound the cache across targets.
_RETENTION_INFO = OrderedDict()


def _retention_comparison(snapshot, platform):
    identity = (_comparable_identity(snapshot, platform), snapshot.redaction_version)
    return hashlib.sha256(json.dumps(identity, separators=(',', ':')).encode()).digest()


def _retention_info(auth, platform, directory, fd, path, match, key, context, *, data=None):
    if data is None:
        # Check private file permissions and the exact bytes even when timestamps are unchanged.
        data = _read_saved_bytes(path, auth, 0, key, fd)
    else:
        _budget(8 * len(data))
    cache_key = context, path.name, hashlib.sha256(data).digest()
    with _LOCK:
        info = _RETENTION_INFO.get(cache_key)
        if info is not None:
            _RETENTION_INFO.move_to_end(cache_key)
    if info is not None:
        # The disclosure record can change independently of the archive.
        if info.origin == 'backup':
            _read_capture_disclosure(path, match[1], fd)
        return info

    loaded = _verify_history_file(auth, platform, directory, path, match, key=key, dir_fd=fd, raw=data)
    complete = dict(loaded.metadata).get('configuration_complete') is True
    info = _RetentionInfo(loaded.captured_at, loaded.origin, _retention_comparison(loaded, platform),
                          (loaded.text.total, loaded.text.sha256) if complete else None)
    with _LOCK:
        _RETENTION_INFO[cache_key] = info
        if len(_RETENTION_INFO) > 256:
            _RETENTION_INFO.popitem(last=False)
    return info


def _publish_history(auth, platform, directory, fd, identity, snapshot, captured, data, key, root, origin,
                     disclosure=None):
    return _history('publish_history', auth=auth, platform=platform, directory=directory, fd=fd, identity=identity,
                    snapshot=snapshot, captured=captured, data=data, key=key, root=root, origin=origin,
                    disclosure=disclosure)


def _remove_orphan_disclosures(fd, pattern):
    """Remove the disclosure files of records that are gone (pruned here, by the shared budget or by 1.0.19)."""
    # The backup is published already; a file left here is removed by the next backup of the target.
    try:
        names = os.listdir(fd)
        present = {match[1] for name in names if (match := pattern.fullmatch(name)) is not None}
        for name in names:
            match = _DISCLOSURE_NAME.fullmatch(name)
            if match is not None and match[1] not in present:
                os.unlink(name, dir_fd=fd)
    except OSError:
        pass


def _verify_history_file(auth, platform, directory, path, match, *, staged=0, key=None, dir_fd=None, raw=None):
    return _history('verify_history_file', auth=auth, platform=platform, directory=directory, path=path,
                    match=match, staged=staged, key=key, dir_fd=dir_fd, raw=raw)


def _read_history_snapshot(auth, platform, directory, identity, *, staged=0, key=None):
    return _history('read_history_snapshot', auth=auth, platform=platform, directory=directory, identity=identity,
                    staged=staged, key=key)


def saved_snapshot_names(auth, platform):
    """The configuration history of the target from disk, newest file first: (target id, [(snapshot id, name)])."""
    return _history('saved_snapshot_names', auth=auth, platform=platform)


def saved_snapshot_text(auth, platform, name):
    return _history('saved_snapshot_text', auth=auth, platform=platform, name=name)


@dataclass(frozen=True)
class BackupInfo:
    snapshot_id: str
    captured_at: str
    identity: tuple
    redaction_version: int = 1


def recent_backups(auth, platform):
    """Read and authorize backup headers without holding multiple snapshots in memory."""
    return _history('recent_backups', auth=auth, platform=platform)


def _comparison_snapshot(auth, identity, platform, *, staged=0, disk_only=False):
    return _history('comparison_snapshot', auth=auth, identity=identity, platform=platform, staged=staged,
                    disk_only=disk_only)
