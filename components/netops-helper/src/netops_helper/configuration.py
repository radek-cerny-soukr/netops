from dataclasses import dataclass, replace
from collections import OrderedDict
from functools import cache
import os
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import zip_longest
from .config_buffers import CHUNK, Content, ContentBuilder, HiddenRecords, ChangedRecords
from netops_core.formats import (ConfigurationBudgetError, ConfigurationRedactionError,  # noqa: F401  (the last two for readers of this module)
                                 ConfigurationRefusedError)
import hashlib
import json
import hmac
import re
import secrets
import sys
from netops_core.registry import layer
from netops_core import api, config_baseline as baseline, config_compare, config_snapshot, config_stream, credential_attributes
from netops_core import ssh as core_ssh  # noqa: F401  (OutputLimitError for snapshot consumers)
from netops_core.disclosure import config_text, config_history
from netops_core.secret_classes import SECRET_CLASS_REDACTION_VERSION
from . import deferred, plugin_host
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

_NO_HOST = type('NoHost', (), {'host': None})()


class _FortinetRules:
    """Functions and data of the Fortinet plugin under one capability prefix, read once through the plugin host.

    A name is looked up on first use and kept. The functions are the plugin's own, so its errors
    (api.Unparsed, api.UnsupportedPlatform) are ValueError already."""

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


@deferred.once
def _ar():
    return layer(api.Family.ARISTA, "read.hcfg")


@deferred.once
def _ju():
    return layer(api.Family.JUNIPER, "read.hcfg")


_cs = plugin_host.cs_proxy


def configuration_rules():
    from .auth import TargetAuth

    _bind_config_services()
    rules = layer(api.Family.CISCO, "read.family_cisco_config_rules")

    def version_module(name):
        # Translate just the missing adapter to its logical name. A missing
        # dependency of the adapter must still abort the profile lookup.
        try:
            return rules.version_module(name)
        except ModuleNotFoundError as exc:
            if not bound.missing_version_layer(name, exc.name):
                raise
            raise ModuleNotFoundError(name=__package__ + "." + name) from exc

    bound = _cs().configuration___rule_modules(
        rules, TargetAuth=TargetAuth, INCOMPARABLE=INCOMPARABLE, _budget=_budget,
        profile_redaction_version=profile_redaction_version, version_module=version_module)
    return bound


@cache
def _rule_modules():
    """The rules of the stored snapshots by family: the module of its plugin, or its file in the role."""
    from . import plugin_host
    return (plugin_host.family_layer('fortios', 'read.config_rules_fortinet'),
            plugin_host.xt_layer('read.config_rules_exos'), plugin_host.ru_layer('read.config_rules_ruckus'),
            configuration_rules(), *_ar()._rule_modules(), *_ju()._rule_modules())


def family_rule(platform, name, default=None):
    """The rule or the property `name` of the family of `platform`; the default for a family without it."""
    return next((getattr(rules, name, default) for rules in _rule_modules() if platform in rules.PLATFORMS), default)


def _first_answer(name, *arguments):
    """The first answer of the families to a question that names no platform, or None."""
    answers = (getattr(rules, name)(*arguments) for rules in _rule_modules() if hasattr(rules, name))
    return next((answer for answer in answers if answer is not None), None)


def __getattr__(name):
    if name == "_VERSION_MODULES":
        return _version_modules()
    if name == "_OTHER_LINE_DIFF_PLATFORMS":
        return _other_line_diff_platforms()
    if name == "_IDENTITY_METADATA_PLATFORMS":
        return _identity_metadata_platforms()
    # The data the plugin owns, for the host group and for readers of this module.
    if name.lstrip('_') in ('SNMP_COMMUNITY_PATHS', 'PRIVATE_PEM', 'HTTP_SCHEME_HEADERS', 'CREDENTIAL_HASH'):
        return getattr(_ft, name.lstrip('_'))
    if name in ('_ADC_ARCHIVE_MAGIC', '_ADC_KEY_FILE', '_ADC_ARCHIVE_OVERHEAD'):
        return getattr(_ft_history, name.lstrip('_'))
    if name == 'FORTIADC_VISIBILITY_MISMATCH':
        return _ft_store.FORTIADC_VISIBILITY_MISMATCH
    if name == 'LINE_DIFF_PLATFORMS':
        return _line_diff_platforms()
    if name in _STREAM_NAMES:
        return getattr(_stream(), name)
    if name == 'StreamRedactor':
        return _stream_redactor()
    raise AttributeError(name)


def _plain(function, *args, **kwargs):
    """Call a plugin function; a policy refusal stays the plain ValueError of the role (the text is the same)."""
    try:
        return function(*args, **kwargs)
    except api.PolicyScopeError as exc:
        raise ValueError(str(exc)) from None


# A header name at the start of its line or after a prefix (a diagnostic "Warning: Proxy-Authorization: Basic ..."):
# the name follows no character of a name (a blank, "=", ">", "|", a bracket or a quote). A name is
# an HTTP token without "'" and "|": no header name holds them, and in a text they quote a header or separate one.
_HEADER_NAME_CHARS = config_text.HEADER_NAME_CHARS
_MARKER_TEXT = config_text.MARKER_TEXT

# The stream redactor of FortiOS and FortiADC is the plugin's; the host group and readers of this module take these names.
# __getattr__ reads them on first use: importing this module loads no plugin.
_STREAM_NAMES = frozenset((
    'FullConfigPolicy', '_HTTP_AUTH_SCHEME', '_HEADER_NAME_FIELDS', '_HEADER_VALUE_FIELDS', '_credential_header',
    'mask_credential_headers', '_CLI_LINE_END'))


def _stream():
    return plugin_host.family_layer('fortios', 'disclosure.stream_redactor')


def _credential_attribute(field, values):
    """Whether the value of a ``set`` line is masked by class credential-attribute (netops_core.credential_attributes):
    ``values`` the words without quotes; an ENC prefix is not part of the value, a placeholder never masked again."""
    if values and values[0] == 'ENC' and len(values) > 1:
        values = values[1:]
    if any(_MARKER_TEXT.fullmatch(value) for value in values):
        return False
    return credential_attributes.attribute_masked(field, list(values), fortinet=True)


def _stored_words(rest):
    return _ft.stored_words(rest)


def project_released(text, platform, *, released=False):
    """Apply the credential-attribute rule to current records and renumber any later placeholders."""
    if released is not False or not family_rule(platform, 'PLUGIN_RECORDS', False) or type(text) is not str:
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
    from . import plugin_host
    text = None if profile is None else _first_answer('response_text', profile, original, secrets, plugin_host.host)
    if text is None:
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


def _snapshot_profile(profile, platform):
    if family_rule(platform, 'ADAPTER_PROFILES', False):
        # A record of redaction version 1 (allowlist) is never compared with or paged as version 2
        # (docs/security/redaction-versions.md): config_snapshot_redaction_changed, take a fresh capture or backup.
        adapter = _version_module(_version_modules()[platform][0])
        if type(profile) is str and profile in adapter.PREVIOUS_PROFILES:
            raise HistoryRedactionChanged(EARLIER_REDACTION_VERSION)
        if type(profile) is not str or profile != adapter.PROFILE:
            raise ValueError('invalid configuration profile')
        return
    if check := family_rule(platform, 'snapshot_profile'):
        check(profile)
        return
    if not family_rule(platform, 'PLUGIN_RECORDS', False):
        raise ValueError('invalid configuration profile')
    from . import plugin_host
    plugin_host.plugin_call('config_profile.snapshot_profile', platform, dict(profile=profile, platform=platform))


# The adapter (or, for ExtremeXOS, also the redactor) module that may name the redaction version of a platform's
# configuration read (REDACTION_VERSION); the first one that names it wins, a platform that names none writes
# version 1 (docs/security/redaction-versions.md).
@deferred.once
def _version_modules():
    return {
        'exos': ('config_exos_adapter', 'config_exos'),
        **_cs().configuration___version_modules,
        **_ar()._VERSION_MODULES,
        **_ju()._VERSION_MODULES,
        'fabric_engine': ('config_fabric_engine_adapter',),
        'ruckus_unleashed': ('ruckus_profile',),
    }


def _version_module(name):
    """Fixed local adapters. Fortinet profiles use the plugin registry separately."""
    return _first_answer('version_module', name)


def profile_redaction_version(platform, profile):
    """The redaction version of a capture of this platform and redaction profile.

    FortiOS and FortiADC: a full profile of the secret-class scheme ('<platform>-full-3:') is version 2; the minimal
    profile and the full profiles of 1.0.17 are version 1. The Ruckus Unleashed allowlisted profile is version 1.
    Other profiles use the REDACTION_VERSION of their adapter or redactor module, else 1.
    """
    if named := family_rule(platform, 'profile_redaction_version'):
        version = named(platform, profile)
        if version is not None:
            return version
    for name in _version_modules().get(platform, ()):
        try:
            module = _version_module(name)
        except ModuleNotFoundError as exc:
            if exc.name != __package__ + "." + name and not _first_answer(
                    'missing_version_layer', name, exc.name):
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


# Direct configuration consumers also run before the full Helper host exists.
def _bind_nxos_stream():
    from . import config_indented

    config_indented.bind_adapter()


@deferred.once
def _bind_config_services():
    plugin_host.cs_layer("read.config_cisco_projection").bind(_budget=_budget)
    rules = plugin_host.cs_config()
    rules.bind_stream_loader(_bind_nxos_stream)
    return rules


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
    if check := family_rule(platform, 'require'):
        check(auth, permission)
        return
    if family_rule(platform, 'ENROLLED_PLATFORM', False):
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
    if check := family_rule(platform, 'check_scope'):
        check(auth)
    elif family_rule(platform, 'ENROLLED_PLATFORM', False):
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
    """The redactor of the plugin with the services of this module, read when a capture starts."""

    def __init__(self, forbidden, section, **options):
        super().__init__(forbidden, section, budget=_budget, available_memory=_available_memory,
                         credential_attribute=_credential_attribute, **options)


# Its base is a class of the plugin. The public name is therefore left to __getattr__, which joins the two on first use.
_RoleServices = StreamRedactor
del StreamRedactor


@cache
def _stream_redactor():
    return type('StreamRedactor', (_RoleServices, _stream().StreamRedactor),
                {'__module__': __name__, '__doc__': _RoleServices.__doc__})


def bounded_consumer(consumer):
    # The role's own function: H/engine admits only a consumer that this module made (module and qualified name).
    inner = config_stream.bounded_consumer(consumer)

    def feed(data):
        inner(data)
    return feed


def redact(raw, forbidden, section, *, policy=None):
    return config_stream.redact(raw, forbidden, section, redactor=sys.modules[__name__].StreamRedactor, policy=policy)


def store(auth, text, hidden, count, section, firmware, *, platform='fortios', profile=PROFILE,
          include_defaults=False, metadata=None, response_secrets=None):
    _snapshot_profile(profile, platform)
    version = profile_redaction_version(platform, profile)
    if check := family_rule(platform, 'check_store'):
        metadata = check(profile, hidden, include_defaults, metadata)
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
@deferred.once
def _other_line_diff_platforms():
    return frozenset(('exos', *_cs().configuration___other_line_diff_platforms,
                                            *_ar()._OTHER_LINE_DIFF_PLATFORMS, 'ruckus_unleashed',
                                            *_ju()._OTHER_LINE_DIFF_PLATFORMS))


_LINE_DIFF = []


def _line_diff_platforms():
    if not _LINE_DIFF:
        _LINE_DIFF.append(_other_line_diff_platforms() | _ft_store.LINE_DIFF_PLATFORMS)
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


@deferred.once
def _identity_metadata_platforms():
    return frozenset(('exos', *_cs().configuration___identity_metadata_platforms,
                                              *_ar()._IDENTITY_METADATA_PLATFORMS, *_ju()._IDENTITY_METADATA_PLATFORMS))


def _comparable_identity(snapshot, platform):
    if compared := family_rule(platform, 'comparable_identity'):
        return compared(snapshot, platform, _IDENTITY_METADATA, PROFILE)
    metadata = snapshot.metadata
    if platform in _identity_metadata_platforms():
        metadata = tuple((key, value) for key, value in metadata if key in _IDENTITY_METADATA)
    identity = snapshot.section, snapshot.firmware, snapshot.profile, snapshot.include_defaults, metadata
    if family_rule(platform, 'COMPARISON_VIEW', False):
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
        if refuse := family_rule(platform, 'refuse_incomparable'):
            refuse(platform, left_identity, right_identity)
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
    if not equal and (platform in _other_line_diff_platforms() or platform in _line_diff_platforms()):
        try:
            _line_diff(left_text, right_text, out, changed,
                       normalize_credentials=(family_rule(platform, 'NUMBERED_CREDENTIALS', False)
                                              and left.profile != PROFILE))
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
    if not family_rule(request.get('platform', 'fortios'), 'PLUGIN_RECORDS', False):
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
    if origin == 'backup' and (check := family_rule(platform, 'check_backup_record')):
        check(record)
    named = family_rule(platform, 'firmware_record_valid')
    valid = None if named is None else named(platform, record['firmware'])
    if valid is None:
        valid = (2 <= len(record['firmware']) <= 3 and
                 all(type(v) is str and len(v) <= 256 for v in record['firmware']))
    if not valid:
        raise ValueError()
    profile = record['profile']
    if check := family_rule(platform, 'check_record_version'):
        check(profile_redaction_version(platform, profile), redaction_version)
    if check := family_rule(platform, 'check_record_policy'):
        check(_history, platform=platform, record=record, redaction_version=redaction_version, origin=origin, key=key)
    metadata = _capture_metadata(record['metadata'] if record['profile'] != PROFILE else None)
    if origin == 'backup' and (record['section'] != 'all' or record['profile'] == PROFILE or not metadata or
                               record['include_defaults'] != (platform in family_rule(platform, 'DEFAULTS_IN_BACKUP', ())) or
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
    if project := family_rule(platform, 'read_projection'):
        projection = project(_history, platform=platform, profile=profile, redaction_version=redaction_version)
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
    if not family_rule(snapshot.scope[1], 'PLUGIN_RECORDS', False):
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
