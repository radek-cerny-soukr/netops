"""Fortinet configuration captures and snapshot selection."""
from contextlib import closing, contextmanager
from typing import Protocol

from netops_core import session as core_session, ssh as core_ssh
from netops_core.formats import ConfigurationBudgetError, ConfigurationRedactionError
from netops_core.read.config_read import (
    CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE, ConfigurationTransportFailed,
    ReadConfiguration, RedactionChanged, filtered_view, raise_transport,
)
from ..disclosure import config_fortiadc, config_fortios


class RedactionStream(Protocol):
    """Stream operations raise only redaction and budget errors from netops_core.formats."""

    limits: object
    maximum: int
    raw_bytes: int
    budget_refusal: str | None
    frame_prompt: str | None
    frame_ended: bool

    def __init__(self, forbidden, section, *, policy, limits): ...
    def feed(self, data: bytes): ...
    def finish(self): ...
    def summary(self): ...
    def close(self): ...


class FortinetConfiguration(ReadConfiguration, Protocol):
    """Read operation services on host.configuration. The host owns all mutable state."""

    StreamRedactor: type[RedactionStream]
    ConfigurationRedactionError: type[ValueError]

    def read_from_device(self, auth, platform, command, **options): ...
    def cli_refused(self, platform, output): ...
    def transport_cause(self, exc): ...
    def transport_failure(self, code, auth): ...
    def fortiadc_history_enabled(self, auth): ...
    def page_arguments(self, offset, limit): ...
    def capture(self, limits, *, target): ...
    def scope(self, auth, platform): ...
    def get_full_snapshot(self, auth, identity, section, *, platform, include_defaults): ...
    def snapshot_redaction_current(self, snapshot, secrets): ...
    def snapshot_metadata(self, snapshot): ...
    def bounded_consumer(self, consumer): ...
    def store(self, auth, text, hidden, count, section, firmware, **options): ...
    def retain_backup(self, auth, identity, section, *, platform): ...
    def retain_history(self, auth, identity, section, *, platform): ...
    def discard_snapshot(self, identity): ...


DIFF_PLATFORMS = {'fortios': 'fortios', 'fortinet': 'fortios', 'fortiadc': 'fortiadc'}
FORTIADC_VISIBILITY_MISMATCH = 'configuration snapshot account visibility mismatch'
REDACTION_PROFILE_REMOVED = "redaction_profile_removed: redaction minimal was removed on FortiOS; use redaction='full'"

SECTIONS = frozenset(('system interface', 'firewall policy', 'firewall address',
                      'router static', 'vpn ipsec phase1-interface'))


def read_command(section, include_all=False):
    if type(include_all) is not bool or not isinstance(section, str):
        raise ValueError('invalid configuration section')
    if section == 'all' and include_all:
        return 'show'
    if section in SECTIONS and not include_all:
        return 'show ' + section
    raise ValueError('invalid configuration section')


def read_variant(platform):
    return 'fortiadc' if platform == 'fortiadc' else 'fortinet'


def check_requested_profile(platform, redaction, dispatch):
    if platform in DIFF_PLATFORMS:
        dispatch('check_profile', platform=platform, redaction=redaction)


def diff_platforms(systems, capability):
    """Only advertise aliases if the host offers the plugin."""
    if 'fortios' in systems:
        return capability('config_read.DIFF_PLATFORMS', 'fortinet')
    return {}


def incomparable(stored, error, marked, mismatch, dispatch):
    return ((stored == 'fortios' and str(error) == mismatch) or
            (not marked and stored in ('fortios', 'fortiadc') and
             dispatch('visibility_mismatch', stored=stored, error=error)))


def baseline_platform(platform, *, fallback=None):
    return DIFF_PLATFORMS.get(platform, platform if fallback is None else fallback)


def check_profile(platform, redaction):
    """Run before the dispatcher's common validation of capture options."""
    if redaction == 'minimal' and platform in ('fortios', 'fortinet'):
        raise ValueError(REDACTION_PROFILE_REMOVED)


def visibility_mismatch(stored, error):
    return stored == 'fortiadc' and str(error) == FORTIADC_VISIBILITY_MISMATCH


def config_read(configuration: FortinetConfiguration, auth, platform, section, include_all, snapshot_id,
                offset, limit, redaction, include_defaults, view, *, persist=False):
    """Fortinet branch after authorization, baseline handling and filter validation."""
    if platform == 'fortiadc' and redaction != 'full':
        raise ValueError(CONFIG_PLATFORM_NOT_SUPPORTED + ': full redaction mode required')
    try:
        return _full_config_read(configuration, auth, platform, section, include_all, snapshot_id, offset, limit,
                                 include_defaults, view, persist=persist)
    except ConfigurationTransportFailed as failure:
        stored = baseline_platform(platform, fallback='fortios')
        return {'ok': False, 'target': auth.alias, 'platform': stored,
                'section': section, **configuration.transport_failure(failure.code, auth)}


@contextmanager
def _redaction_stream(configuration, forbidden, section, policy, limits):
    # The host may still expose its own exception class during integration.
    host_error = getattr(configuration, 'ConfigurationRedactionError', ConfigurationRedactionError)
    errors = (ConfigurationRedactionError, host_error)
    try:
        with closing(configuration.StreamRedactor(forbidden, section, policy=policy, limits=limits)) as stream:
            yield stream, errors
    except errors as exc:
        # Only the stream redactor knows the policy-checked section path. Never echo a
        # foreign exception's message, location or other device-supplied attributes.
        try:
            error = exc if type(exc) is ConfigurationRedactionError else ConfigurationRedactionError(exc.reason)
        except Exception:
            raise ValueError('configuration capture-failed; output withheld') from None
        raise ValueError('configuration ' + error.reason + error.location + '; output withheld') from None
    except ValueError:
        raise
    except Exception:
        raise ValueError('configuration capture-failed; output withheld') from None


def _full_config_read(configuration: FortinetConfiguration, auth, platform, section, include_all, snapshot_id,
                      offset, limit, include_defaults, view, *, persist=False):
    platform = baseline_platform(platform, fallback='fortios')
    wire_platform = read_variant(platform)
    adapter = config_fortiadc if platform == 'fortiadc' else config_fortios
    forbidden = auth.redaction_secrets
    retain_adc = (platform == 'fortiadc' and section == 'all' and include_defaults and
                  configuration.fortiadc_history_enabled(auth))
    command = (adapter.read_command(section, include_all, include_defaults, configuration=configuration)
               if platform == "fortios" else adapter.read_command(section, include_all, include_defaults))
    configuration.page_arguments(offset, limit)
    with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, platform)):
        if snapshot_id:
            cached = configuration.get_full_snapshot(auth, snapshot_id, section, platform=platform,
                                                       include_defaults=include_defaults)
            firmware, text, count, identity = cached.firmware, cached.text, cached.redacted_count, snapshot_id
            if not configuration.snapshot_redaction_current(cached, forbidden):
                raise RedactionChanged()
            policy = (config_fortios.policy_for(firmware, configuration=configuration, backup=cached.origin == 'backup')
                      if platform == 'fortios' else adapter.policy_for(firmware, configuration=configuration))
            if cached.profile != policy.identifier or cached.redaction_version != policy.redaction_version:
                raise ValueError('configuration snapshot policy mismatch')
            profile = cached.profile
            version = cached.redaction_version
            metadata = configuration.snapshot_metadata(cached)
        else:
            if snapshot_id != '' or offset != 0:
                raise ValueError('a nonzero page offset requires an existing snapshot')
            try:
                rc, status = configuration.read_from_device(auth, wire_platform, 'get system status')
            except Exception as exc:
                raise_transport(exc, configuration.transport_cause)
                raise ValueError('configuration transport-failed during identity read; output withheld') from None
            if rc != 0 or configuration.cli_refused(wire_platform, status):
                raise ValueError('configuration device-refused during identity read; output withheld')
            try:
                # A version or build outside the tested ones is read with the nearest field
                # policy and reported in firmware_support; only an unreadable identity or product is refused.
                firmware, metadata = adapter.verify_identity(status)
            except ValueError:
                raise ValueError(IDENTITY_UNVERIFIABLE) from None
            policy = (config_fortios.policy_for(firmware, configuration=configuration, backup=persist)
                      if platform == 'fortios' else adapter.policy_for(firmware, configuration=configuration))
            profile = policy.identifier
            version = policy.redaction_version
            capture_section, object_name = (adapter.object_section(section)
                                            if platform == 'fortiadc' and section != 'all' else (section, None))
            with _redaction_stream(configuration, forbidden, capture_section, policy,
                                   auth.configuration_limits) as (capture, errors):
                tls_fields = (config_fortiadc.TLSGetFields(capture, section, command)
                              if platform == 'fortiadc' and capture_section == config_fortiadc.TLS_GET_FAMILY else None)
                normalizer = (config_fortiadc.Normalizer(tls_fields.feed if tls_fields else capture.feed, capture.maximum,
                                                         object_name=object_name, line_limit=capture.limits.physical_line_bytes)
                              if platform == 'fortiadc' else None)
                try:
                    consumer = configuration.bounded_consumer(normalizer.feed if normalizer else capture.feed)
                    rc, raw = configuration.read_from_device(auth, wire_platform, command, stdout_consumer=consumer)
                except core_ssh.OutputLimitError:
                    raise ValueError('configuration capture-limit-exceeded; output withheld') from None
                except core_ssh.OutputConsumerError as exc:
                    if capture.budget_refusal is not None:
                        raise ConfigurationBudgetError(capture.budget_refusal) from None
                    failure = exc.__context__
                    if isinstance(failure, errors):
                        raise failure from None
                    raise ValueError('configuration redaction-unverifiable; output withheld') from None
                except errors:
                    raise
                except ConfigurationBudgetError:
                    raise
                except ValueError as exc:
                    raise_transport(exc, configuration.transport_cause)
                    raise ConfigurationRedactionError('redaction-unverifiable') from None
                except core_session.SessionError as exc:
                    if normalizer and b'\n' in normalizer.candidate:
                        raise ConfigurationRedactionError('redaction-unverifiable', line=1) from None
                    if (exc.code in {"timeout", "idle_timeout", "disconnected", "page_limit"}
                            and (normalizer.raw_bytes if normalizer else capture.raw_bytes)):
                        raise ConfigurationRedactionError('stream-incomplete') from None
                    raise_transport(exc, configuration.transport_cause)
                    raise ValueError('configuration transport-failed during capture; output withheld') from None
                except Exception as exc:
                    raise_transport(exc, configuration.transport_cause)
                    raise ValueError('configuration transport-failed during capture; output withheld') from None
                if rc != 0:
                    raise ValueError('configuration device-refused during capture; output withheld')
                if raw:
                    raise ValueError('configuration transport-contract-failed; output withheld')
                if normalizer:
                    try:
                        missing = normalizer.finish()
                        if tls_fields and not missing:
                            tls_fields.finish()
                    except ConfigurationRedactionError:
                        raise
                    except ValueError:
                        raise ConfigurationRedactionError('stream-incomplete') from None
                    if missing:
                        raise ValueError('configuration object not found; output withheld')
                framed = capture.frame_prompt is not None
                text, hidden, count = capture.finish()
                if platform == 'fortiadc':
                    full_adc = section == 'all' and include_defaults
                    if ((framed or full_adc) and not capture.frame_ended or
                            full_adc and not adapter.full_capture_complete(text)):
                        raise ConfigurationRedactionError('stream-incomplete')
                    metadata = adapter.assess(text, auth.login, section, include_defaults=include_defaults)
                else:
                    metadata = adapter.assess(text, auth.login, metadata)
                # The stored, hashed and paged text is what the client receives after proxy and worker.
                text = configuration.response_content(text, forbidden)
                if section != 'all':
                    metadata['configuration_complete'] = False
                    metadata['visibility_limitations'].append('requested-section-only')
                metadata.update(capture.summary())
                if metadata['unverified_count']:
                    metadata['configuration_complete'] = False
                    if metadata['unverified_count'] > metadata['unsupported_format_count']:
                        metadata['visibility_limitations'].append('schema-fields-unverified')
                    if metadata['unsupported_format_count']:
                        metadata['visibility_limitations'].append('formats-not-verified')
                identity = configuration.store(auth, text, hidden, count, section, firmware,
                                               platform=platform, profile=policy.identifier,
                                               include_defaults=include_defaults, metadata=metadata,
                                               response_secrets=forbidden)
        capture = hidden = cached = None
        try:
            if persist:
                return configuration.retain_backup(auth, identity, section, platform=platform)
            view_fields = filtered_view(
                configuration, identity, view, offset, limit,
                (lambda: configuration.get_full_snapshot(auth, identity, section, platform=platform,
                                                         include_defaults=include_defaults)), forbidden,
                current=True)
            response = {'ok': True, 'target': auth.alias, 'platform': platform, 'view': 'running',
                    'snapshot_id': identity, 'snapshot_sha256': configuration.content_digest(text),
                    'redaction_profile': profile, 'redaction_version': version, 'redacted_count': count,
                    'redaction': 'full',
                    'include_defaults': include_defaults, 'capture_complete': True,
                    'section': section, 'command': command, **metadata,
                    'firmware': dict(zip(('model', 'version', 'build'), firmware)), **view_fields}
            support = (adapter.firmware_support(firmware, section=section) if platform == 'fortiadc'
                       else adapter.firmware_support(firmware))
            if support['status'] != 'tested':
                # The field policy of the nearest tested version redacted this snapshot: its secret fields and
                # secret names; fields it does not list are published.
                response['policy_firmware'] = adapter.policy_firmware(firmware)
            response["firmware_support"] = support
            if (platform == 'fortiadc' and section != 'all' and
                    adapter.object_section(section)[0] == config_fortiadc.TLS_GET_FAMILY):
                response['normalized_from_get'] = True
            if not snapshot_id and (platform == 'fortios' or retain_adc):
                response.update(configuration.retain_history(auth, identity, section, platform=platform))
            text = None
            return response
        except BaseException:
            if not snapshot_id:
                configuration.discard_snapshot(identity)
            raise
