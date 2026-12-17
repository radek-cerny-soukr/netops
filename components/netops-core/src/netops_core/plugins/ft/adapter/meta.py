"""Fortinet part of the Admin execution metadata (the FortiOS and FortiADC branches of A/execute).

Pure functions and constants. The role keeps the state (the journal, locks, the runtime) and the dispatch between
the families; it passes what it holds as parameters and calls ``host.execute`` for the journal steps.
"""

from __future__ import annotations

from ..plan import fortiadc, fortios, fortios_lease, fortios_secrets

FORTIOS = "fortios"
FORTIADC = "fortiadc"
FORTIOS_PLATFORMS = (FORTIOS, FORTIADC)

ADC_ACTION_KIND = "fortiadc-action"
ADC_ENC_PREVIEW = "fortiadc-enc"
ADC_ENC_COVERAGE = "fortiadc.configuration-scope.enc/"
LOG_ACCESS_VERIFIED = ("no log export enabled, globally or in a VDOM; only super_admin administrators read the event"
                       " log and the automation action")
TOKEN_REVOKED = "API user and access profile of the safeguard deleted and read back absent"

# the Fortinet entries of the role's CLEAR_KINDS and IRREVERSIBLE_KINDS
CLEAR_KINDS = {FORTIADC: "fortiadc-clear", FORTIOS: fortios_lease.KIND}
IRREVERSIBLE_KINDS = (*CLEAR_KINDS.values(), ADC_ACTION_KIND, fortios.IPSEC_RECOVERY_KIND)

SCHEMA_ADAPTER = "schema_fortios"
CERTIFICATE_TABLES = (fortiadc.CERT_TABLE, fortiadc.CERT_GROUP, fortiadc.CERT_MEMBER)


class BatchUndoIdentity(dict):
    """The expected state of the undo of a profile batch: each step of the original batch whose created object is
    bound to the UUID both accounts read back (engine.tracks_registered_fortios_uuid), by its index, mapped to the
    UUID its step result journaled (None when the journal holds none). The rest is checked step by step (ANY_STATE)."""


def secret_tag_key_applies(access, device) -> bool:
    """The FortiOS half of the role's _keyed condition: the access takes the HMAC key of the state's secret tags."""
    return hasattr(type(access), "secret_tag_key") and getattr(device, "platform", None) == FORTIOS


def adapter_key(platform: str, schema=False):
    """The FortiOS and FortiADC half of the role's _adapter: the key of the adapter module, or None when the
    platform is another family's (the role dispatches those)."""
    if platform not in FORTIOS_PLATFORMS:
        return None
    return SCHEMA_ADAPTER if schema and platform == FORTIOS else platform


def snapshot_variant(platform: str, table):
    """The FortiADC half of the role's _snapshot: which completion of the snapshot text the adapter applies
    ("certificates", "profiles"); None for FortiOS, which returns the text unchanged."""
    if platform != FORTIADC:
        return None
    return "certificates" if table in CERTIFICATE_TABLES else "profiles"


def compensating_spec(base, record, access):
    """The prompt spec of a compensating write: a FortiADC SNMP plan carries the secret bundle of the access."""
    if record["plan"].get("fortiadc_snmp"):
        return fortios_secrets.SecretSpec(base, access.secret_bundle)
    return base


def token_revocation(host, runtime, record, plan, removed) -> None:
    """The evidence of a log-guarded webhook safeguard: the token is revoked only when the removal of the whole
    safeguard, its API user and access profile included, was proven by readback. The role calls it for the FortiOS
    adapter only."""
    from . import exec_fortios

    if exec_fortios.log_guarded(plan):
        host.execute.step(runtime, record, "safeguard_token_revoked" if removed else "safeguard_token_revoke_unverified",
                          TOKEN_REVOKED if removed else None)
