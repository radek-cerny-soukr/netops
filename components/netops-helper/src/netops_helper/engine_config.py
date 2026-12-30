"""The configuration read and the configuration diff of the Helper engine.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from contextlib import contextmanager
from functools import cache
import re
from types import SimpleNamespace
from typing import Any

from netops_core.api import Family
from netops_core.registry import layer
from netops_core.transport_probe import _CONFIG_SCOPE_MISMATCH
from netops_core.config_snapshot import RedactionVersionChanged
from netops_core.read.config_read import (
    ConfigurationTransportFailed, RedactionChanged, admit_snapshot, config_read as read_configuration, diff_profile,
    filtered_view as read_filtered_view, raise_transport,
)

from . import engine as _engine
from . import configuration, deferred, plugin_host
from .auth import TargetAuth

_audit_device_call = _engine._audit_device_call

# What the rules of a plugin need of the engine, looked up at each use.
_RULE_SERVICES = SimpleNamespace(
    ruckus=lambda: _engine._RUCKUS,
    exos_config_read=lambda *args, **kwargs: _engine._exos_config_read(*args, **kwargs),
    exos_live_diff=lambda *args: _engine._exos_live_diff(*args))


_rules = plugin_host.cs_config
_services = plugin_host.cs_engine


@_audit_device_call
def config_read(auth: TargetAuth, platform: str, section: str, include_all: bool = False,
                snapshot_id: str = '', offset: int = 0, limit: int = 48000,
                redaction: str = 'full', include_defaults: bool = False, *,
                contains: str | None = None, context: int = 0,
                content_sha256: str | None = None, filter_sha256: str | None = None,
                approve_baseline: bool = False, strict_view=None) -> dict[str, Any]:
    try:
        return read_configuration(_config_read, configuration, auth, platform, section, include_all, snapshot_id,
                                  offset, limit, redaction, include_defaults, contains=contains, context=context,
                                  content_sha256=content_sha256, filter_sha256=filter_sha256,
                                  approve_baseline=approve_baseline, strict_view=strict_view)
    except RedactionChanged:
        raise _engine._pagination_refused(_engine._CONFIG_REDACTION_CHANGED) from None


def _config_read(auth, platform, section, include_all=False, snapshot_id='', offset=0, limit=48000,
                 redaction='full', include_defaults=False, *, contains=None, context=0,
                 content_sha256=None, filter_sha256=None, approve_baseline=False, persist=False, strict_view=None):
    configuration.require(auth, platform, 'read')
    if type(approve_baseline) is not bool:
        raise ValueError('invalid baseline approval')
    if approve_baseline:
        if refuse := configuration.family_rule(platform, 'refuse_baseline_approval'):
            refuse()
        configuration.require(auth, platform, 'compare')
        if (not snapshot_id or content_sha256 is None or offset != 0 or contains is not None or
                filter_sha256 is not None or context != 0):
            raise ValueError('baseline approval requires an existing unfiltered snapshot and content_sha256')
        source_sha256 = strict_view.source_sha256 if strict_view is not None else content_sha256
        response = _engine.config_read(auth, platform, section, include_all, snapshot_id, offset, limit,
                               redaction, include_defaults, content_sha256=source_sha256)
        if response.get('ok'):
            stored = platform if platform in _engine._OTHER_DIFF_PLATFORMS else _engine._fortinet_configuration(
                'baseline_platform', platform=platform)
            with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, stored)):
                try:
                    response.update(configuration.approve_baseline(auth, snapshot_id, section, content_sha256,
                                                                   platform=stored, strict_view=strict_view))
                except configuration.ConfigurationBaselineError as exc:
                    raise _engine.ConfigurationRefusal('config_baseline_unavailable', str(exc)) from None
        return response
    rules = configuration._read_rules()
    if rules is not None:
        rules.check_requested_profile(platform, redaction, _engine._fortinet_configuration)
    if redaction not in ('minimal', 'full') or type(include_defaults) is not bool:
        raise ValueError('invalid configuration capture options')
    configuration.filter_arguments(contains, context, content_sha256, filter_sha256)
    if offset and (contains is not None or filter_sha256 is not None) and (
            content_sha256 is None or filter_sha256 is None):
        raise ValueError('configuration filter continuation requires both fingerprints')
    if not snapshot_id and (content_sha256 is not None or filter_sha256 is not None):
        raise ValueError('configuration fingerprints require an existing snapshot')
    view = (contains, context, content_sha256, filter_sha256)
    if read := configuration.family_rule(platform, 'config_read'):
        return read(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                    persist=persist, services=_RULE_SERVICES)
    family = plugin_host.capture_families().get(platform)
    if (family._config_read(platform, configuration.family_rule) if family else
            configuration.family_rule(platform, 'CLI_CONFIG_READ', False)):
        return _rules().engine_config___config_read(
            auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
            platform, persist=persist, _engine=_services.capture(platform), host=plugin_host.host())
    if rules is None:
        raise plugin_host._refused(platform)
    return plugin_host.plugin_call("config_read", rules.read_variant(platform), dict(
        auth=auth, platform=platform, section=section, include_all=include_all, snapshot_id=snapshot_id,
        offset=offset, limit=limit, redaction=redaction, include_defaults=include_defaults, view=view,
        persist=persist), services=SimpleNamespace(host=SimpleNamespace(configuration=_ConfigurationBindings())))


class _ConfigurationBindings:
    """H/configuration with the transport members of this engine, looked up at each use: the plugin's configuration
    read always meets the engine's current `read_from_device`, `_cli_refused`, `_transport_cause` and `_transport_failure`."""

    def __getattr__(self, name):
        if name == "read_from_device":
            return _engine.read_from_device
        if name == "cli_refused":
            return _engine._cli_refused
        if name == "transport_cause":
            return _engine._transport_cause
        if name == "transport_failure":
            return _engine._transport_failure
        return getattr(configuration, name)


def _raise_transport(exc: BaseException) -> None:
    raise_transport(exc, _engine._transport_cause)


def _filtered_view(configuration, identity, view, offset, limit, lookup, secrets=(), *, current=False, profile=None):
    try:
        return read_filtered_view(configuration, identity, view, offset, limit, lookup, secrets, current=current,
                                  profile=profile)
    except RedactionChanged:
        raise _engine._pagination_refused(_engine._CONFIG_REDACTION_CHANGED) from None


def _config_firmware_fields(adapter, firmware, *, backup=False, function=None):
    """Return firmware fields based on the identity and the adapter's tested builds.

    A tested identity adds nothing, so its reply stays as before.  Another model, version or build is no
    refusal: the reply carries ``firmware_support`` (netops_core.tested, machine-readable) and no warning. Pages of a stored config_backup use the tested identities for config_backup. The
    EXOS adapter excludes read-only Switch Engine evidence from that list.

    Only the EXOS adapter (config_exos_adapter.firmware_support) accepts the keyword ``backup``; the other
    adapters take the firmware alone, so ``backup=True`` is passed only with the EXOS adapter (_exos_capture).
    The config_backup reply itself carries no firmware fields: _exos_capture returns retain_backup before this
    function and backup.capture publishes only the archive fields, so the firmware identity and firmware_support
    of a backup appear when it is read (config_read with its snapshot_id).

    ``function`` names a FortiADC read other than the configuration read; only that adapter accepts it.
    """
    from netops_core import tested
    options = {**({'backup': True} if backup else {}), **({'function': function} if function else {})}
    support = adapter.firmware_support(firmware, **options)
    if tested.is_tested(support):
        return {}
    return {'firmware_support': support}


def _identity_refused():
    """A device refusal of an EXOS/IOS family identity read: the same device-refused class as a refused capture.

    The text stays 'during identity read'; the chained fixed capture refusal lets the worker answer with the
    device-refused category (-32602 and guidance), as for a refused capture, instead of an internal error.
    """
    raise ValueError('configuration device-refused during identity read; output withheld') from (
        configuration.ConfigurationRefusedError())


# config_diff platforms: the requested name -> the snapshot platform. The Fortinet names are the plugin's single table
# (`P/read/config_read.DIFF_PLATFORMS`); EXOS and the IOS family compare only snapshots of their exact config_read profile.
__getattr__ = deferred.attributes(
    __name__,
    _OTHER_DIFF_PLATFORMS=deferred.once(lambda: (
        *configuration._xt().DIFF_PLATFORMS, *_rules().engine_config____getattr__,
        *plugin_host.ar_page()._OTHER_DIFF_PLATFORMS, *configuration._ru().DIFF_PLATFORMS,
        *plugin_host.ju_page()._OTHER_DIFF_PLATFORMS)),
    _MARKER_DIFF_PLATFORMS=deferred.once(lambda: frozenset((
        *configuration._xt().MARKER_DIFF_PLATFORMS, *_rules().engine_config____getattr__,
        *plugin_host.ar_page()._MARKER_DIFF_PLATFORMS, *configuration._ru().MARKER_DIFF_PLATFORMS,
        *plugin_host.ju_page()._MARKER_DIFF_PLATFORMS))),
)


@cache
def _diff_platforms():
    platforms = {name: name for name in _engine._OTHER_DIFF_PLATFORMS}
    if rules := configuration._read_rules():
        platforms.update(rules.diff_platforms(plugin_host.registry().systems, plugin_host.capability))
    return platforms


def _diff_platform(platform):
    return platform if platform in _engine._OTHER_DIFF_PLATFORMS else _diff_platforms()[platform]


@_audit_device_call
def config_diff(auth: TargetAuth, platform: str, base_snapshot: str,
                other_snapshot: str, offset: int = 0, limit: int = 48000, secret_offset: int = 0) -> dict[str, Any]:
    configuration.require(auth, platform, 'compare')
    configuration.page_arguments(offset, limit)
    if type(secret_offset) is not int or not 0 <= secret_offset <= 1073741824:
        raise ValueError('invalid secret change page')
    startup = configuration.family_rule(platform, 'STARTUP_COMPARISON', {})
    live = (plugin_host.ar_page().config_diff(platform, base_snapshot, other_snapshot, startup)
            if platform in plugin_host.ar_page().PLATFORMS else
            _rules().engine_config__config_diff(platform, base_snapshot, other_snapshot, startup))
    if live:
        family_engine = layer(Family.CISCO, "read.family_cisco_engine")
        adapter = family_engine._ios_family_adapter(platform, _engine=_services.capture(platform))
        if offset or secret_offset:
            raise ValueError('active startup comparison starts at offset zero; use its snapshot IDs for later pages')
        try:
            base_snapshot, other_snapshot, native_status, firmware_fields = family_engine._startup_live_diff(
                auth, adapter, _engine=_services, host=plugin_host.host())
        except ConfigurationTransportFailed as failure:
            return {'ok': False, 'target': auth.alias, 'platform': platform, **_engine._transport_failure(failure.code, auth)}
        except ValueError as failure:
            match = re.match(r'configuration (device-refused|stream-incomplete|capture-limit-exceeded|'
                             r'redaction-unverifiable)\b', str(failure))
            return {'ok': False, 'target': auth.alias, 'platform': platform,
                    'error_code': match[1] if match else 'configuration-capture-failed',
                    'error': startup[platform] +
                             ' running/startup comparison could not capture both configurations'}
    stored = _diff_platform(platform)
    if refuse := configuration.family_rule(stored, 'refuse_baseline_comparison'):
        refuse(base_snapshot)
    if compare_live := configuration.family_rule(stored, 'live_diff'):
        response = compare_live(auth, base_snapshot, other_snapshot, offset, secret_offset, _RULE_SERVICES)
        if response is not None:
            return response

    @contextmanager
    def candidate_session(auth, platform):
        address = _engine._resolve_target_ipv4(auth)[0]
        known = _engine.host_key_line(auth, address, platform)
        with _engine._paced_connection(address, auth.port, platform):
            with _engine.core_session.Session(
                    address, auth.port, auth.login, _engine.DeviceCredential(auth), known,
                    legacy_ssh=auth.legacy_ssh, timeout_seconds=_engine._SSH_LOGIN_TIMEOUT_SECONDS) as session:
                yield session

    def junos_live_diff(auth, platform, base, other, offset, limit, secret_offset):
        services = SimpleNamespace(
            _ios_identity=_rules().engine_config__config_diff__junos_live_diff(_engine=_services),
            _transport_failure=_engine._transport_failure,
            _config_firmware_fields=_engine._config_firmware_fields, read_from_device=_engine.read_from_device,
            _cli_refused=_engine._cli_refused, candidate_session=candidate_session,
            _SSH_LOGIN_TIMEOUT_SECONDS=_engine._SSH_LOGIN_TIMEOUT_SECONDS,
            _SSH_READ_TIMEOUT_SECONDS=_engine._SSH_READ_TIMEOUT_SECONDS)
        return plugin_host.ju_page().family_junos_engine._junos_live_diff(
            auth, platform, base, other, offset, limit, secret_offset, _engine=services)

    response = plugin_host.ju_page().config_diff(
        auth, stored, base_snapshot, other_snapshot, offset, limit, secret_offset, _junos_live_diff=junos_live_diff)
    if response is not None:
        return response
    marked = stored in _engine._MARKER_DIFF_PLATFORMS
    guarded = marked or configuration.family_rule(stored, 'PLUGIN_RECORDS', False)
    admit = None
    if guarded:
        forbidden = auth.redaction_secrets

        def admit(snapshot):
            # The same guard as a config_read page from a snapshot: a session secret added after the
            # capture would change the stored text, so neither snapshot is compared; a fresh pair redacts it.
            admit_snapshot(configuration, snapshot, forbidden)
    with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, stored)):
        try:
            text, changed, identical, metadata = configuration.compare(
                auth, base_snapshot, other_snapshot, platform=stored, with_metadata=True, admit=admit)
        except _engine.PaginationRefused:
            raise
        except (RedactionChanged, configuration.HistoryRedactionChanged):
            raise _engine._pagination_refused(_engine._CONFIG_REDACTION_CHANGED) from None
        except RedactionVersionChanged as exc:
            # docs/security/redaction-versions.md, rule 1: records of different redaction versions are never compared.
            raise _engine.SnapshotIncomparable('redaction_version_changed', str(exc)) from None
        except configuration.ConfigurationBaselineError as exc:
            raise _engine.ConfigurationRefusal('config_baseline_unavailable', str(exc)) from None
        except configuration.DiffLimitExceeded as exc:
            # The line diff of the EXOS/IOS family exceeds its fixed bound (verification) or the memory budget
            # (verification): a fixed code and one of two fixed texts.
            message = str(exc)
            if message not in (configuration.DIFF_LIMIT_EXCEEDED, configuration.DIFF_BUDGET_EXCEEDED):
                message = configuration.DIFF_LIMIT_EXCEEDED
            raise _engine.ConfigurationRefusal('config_diff_limit_exceeded', message) from None
        except ValueError as exc:
            rules = configuration._read_rules()
            if (marked and str(exc) in (configuration.INCOMPARABLE, _CONFIG_SCOPE_MISMATCH) or
                    rules is not None and rules.incomparable(
                        stored, exc, marked, configuration.INCOMPARABLE, _engine._fortinet_configuration)):
                raise _engine.SnapshotIncomparable('config_snapshot_incomparable', str(exc)) from None
            raise
        if guarded:
            # The paged diff text is redacted with the same session secrets as the final reply.
            try:
                profile = diff_profile(metadata)
                text = configuration.response_content(text, forbidden, profile=profile)
            except configuration.ConfigurationBudgetError:
                raise _engine.ConfigurationRefusal('config_diff_limit_exceeded',
                                           configuration.DIFF_BUDGET_EXCEEDED) from None
        changes, next_secret = changed.page(secret_offset)
        response = {'ok': True, 'target': auth.alias, 'platform': stored,
                'base_snapshot': base_snapshot, 'other_snapshot': other_snapshot,
                'identical': identical, 'secrets_changed': changes,
                'secret_offset': secret_offset, 'next_secret_offset': next_secret,
                'secrets_changed_count': len(changed), **metadata, **configuration.payload(text, offset, limit)}
        if named := configuration.family_rule(stored, 'diff_firmware_fields'):
            response.update(named(auth, metadata, _RULE_SERVICES))
        if marked:
            # Hidden (MARKER) lines are constants in both snapshots: identical means only that the visible
            # redacted text is equal; a change confined to hidden lines is not visible (no hidden-line hashes).
            response['hidden_lines_compared'] = False
        if live:
            response.update(firmware_fields)
        else:
            response.update(layer(Family.CISCO, "read.family_cisco_config").stored_firmware_fields(
                stored, metadata, _engine=_services))
        if live:
            if native_status is False and not identical:
                native_status = None
            response['unsaved_changes'] = native_status
            response['comparison_status'] = 'incomplete' if native_status is None else 'verified'
            if native_status is None:
                response['comparison_reason'] = 'native-diff-unavailable-or-inconsistent'
        text = changed = None
        return response
