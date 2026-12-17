"""Snapshot paging and transport errors shared by configuration readers."""
import hmac
from typing import Protocol

from netops_core.host import HelperConfiguration


CONFIG_PLATFORM_NOT_SUPPORTED = 'config_platform_not_supported'
IDENTITY_UNVERIFIABLE = 'configuration identity-unverifiable; output withheld'


class ReadConfiguration(HelperConfiguration, Protocol):
    """The configuration group supplied by a read operation's Helper host."""

    HistoryRedactionChanged: type[Exception]

    def response_content(self, text, secrets, *, profile=None): ...
    def filter_digest(self, identity, contains, context): ...
    def filtered_snapshot(self, lookup, identity, contains, context, offset, secrets): ...
    def content_digest(self, text): ...
    def payload(self, text, offset, limit): ...


class RedactionChanged(ValueError):
    """The caller must restart pagination or comparison with fresh captures."""


def config_read(dispatch, configuration: ReadConfiguration, *args, **kwargs):
    """Keep the audit boundary and platform dispatcher in the caller."""
    try:
        return dispatch(*args, **kwargs)
    except configuration.HistoryRedactionChanged:
        raise RedactionChanged() from None


def admit_snapshot(configuration, snapshot, forbidden):
    if configuration.response_content(snapshot.text, forbidden, profile=snapshot.profile) is not snapshot.text:
        raise RedactionChanged()


def diff_profile(metadata):
    return metadata.get('base_capture', {}).get('redaction_profile')


class ConfigurationTransportFailed(ValueError):
    """A configuration read whose device transport failed; only its class leaves the engine."""

    def __init__(self, code: str) -> None:
        super().__init__('configuration transport-failed; output withheld')
        self.code = code


def raise_transport(exc: BaseException, transport_cause) -> None:
    code = transport_cause(exc)
    if code is not None:
        raise ConfigurationTransportFailed(code) from None


def filtered_view(configuration, identity, view, offset, limit, lookup, secrets=(), *, current=False, profile=None):
    contains, context, content_sha256, filter_sha256 = view
    fingerprint = configuration.filter_digest(identity, contains, context)
    if filter_sha256 is not None and not hmac.compare_digest(filter_sha256, fingerprint):
        raise ValueError('configuration filter changed; restart at offset 0')
    filtered, total_lines, matched_lines = configuration.filtered_snapshot(lookup, identity, contains, context, offset,
                                                                           secrets)
    if (current and contains is not None and
            configuration.response_content(filtered, secrets, profile=profile) is not filtered):
        # A cached filtered view predates a session secret; never page it with its old hash.
        raise RedactionChanged()
    if content_sha256 is not None and not hmac.compare_digest(
            content_sha256, configuration.content_digest(filtered)):
        raise ValueError('configuration content changed; restart at offset 0')
    fields = configuration.payload(filtered, offset, limit)
    if contains is not None:
        fields.update(total_lines=total_lines, matched_lines=matched_lines, filter_sha256=fingerprint)
    return fields
