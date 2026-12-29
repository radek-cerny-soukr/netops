"""Pseudonyms of names from failed management logins in Helper answers (docs/security/secret-classes.md).

A name of a failed login to device management (SSH, HTTPS GUI, API, console) that is not an account of the target
is replaced by its stable pseudonym ``user#xxxxxxxx`` (``netops_core.pseudonym``); the line patterns and the decision
are ``netops_core.failed_login``. Every other name and every other line stay as they are. User-plane authentication
(VPN, 802.1X/NetLogin, captive portal, firewall authentication) is not recognized and stays unchanged.

A name stays visible when a line of the same text says the account exists, when it is the NetOps login of the
target, an account of the newest saved full configuration of the target (no device read; the account list is kept
in memory per target and snapshot id, so a new snapshot is read once), logged in successfully in the same text, a
common name, a placeholder or already a pseudonym. Without a saved configuration the account list is empty.

The caller runs this after the known-target-secret rule (a typed known password is masked as a whole first) and
before paging and hashing, so ``content_sha256`` describes the text with the pseudonyms. Nothing here fails a read:
an unusable history gives an empty account list and an unusable root a key of this process
(``netops_core.pseudonym.load_key``).
"""
from __future__ import annotations

import os
import threading
from collections import OrderedDict
from pathlib import Path

from netops_core import failed_login, pseudonym
from netops_core.api import Family
from netops_core.registry import layer

from . import deferred


@deferred.once
def _config_platforms():
    # Helper SSH profile -> configuration platform of the saved snapshots.
    return {
        "fortinet": "fortios", "exos": "exos",
        **layer(Family.CISCO, "read.hcfg").login_pseudonyms__snapshot_accounts(),
        "arista_eos": "arista_eos", "juniper_junos": "juniper_junos",
        "juniper_junos_els": "juniper_junos_els",
    }


__getattr__ = deferred.attributes(__name__, _CONFIG_PLATFORMS=_config_platforms)
_CACHE_ENTRIES = 256
_ACCOUNTS: OrderedDict = OrderedDict()
_LOCK = threading.Lock()


def root_path() -> Path:
    """The pseudonym root of the Helper: ``<state>/helper/pseudonym.key`` (created by ``init`` and the bootstrap)."""
    try:
        from netops.files import STATE
    except ImportError:
        STATE = Path(os.environ.get("NETOPS_STATE_DIR", "/var/lib/netops"))
    return Path(STATE) / "helper" / pseudonym.ROOT_FILE


def _snapshot_entry(target, snapshot_id, load):
    key = (target, snapshot_id)
    with _LOCK:
        if key in _ACCOUNTS:
            _ACCOUNTS.move_to_end(key)
            return _ACCOUNTS[key]
    entry = load()
    with _LOCK:
        _ACCOUNTS[key] = entry
        while len(_ACCOUNTS) > _CACHE_ENTRIES:
            _ACCOUNTS.popitem(last=False)
    return entry


def snapshot_accounts(auth, profile) -> frozenset:
    """Casefolded local accounts of the newest saved full configuration of the target; empty without one."""
    from . import configuration

    platform = _config_platforms().get(profile)
    if platform is None:
        return frozenset()
    try:
        target, names = configuration.saved_snapshot_names(auth, platform)
        # Newest first; a FortiOS section read is saved too, so newer partial snapshots are skipped (each is read once).
        for snapshot_id, name in names:
            def load(name=name):
                section, text = configuration.saved_snapshot_text(auth, platform, name)
                return section == "all", failed_login.account_names(profile, text)

            full, accounts = _snapshot_entry(target, snapshot_id, load)
            if full:
                return accounts
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        pass
    return frozenset()


def pseudonymize(text: str, auth, profile: str) -> str:
    """``text`` with the names of failed management logins that are not accounts of the target pseudonymized."""
    if not isinstance(text, str) or not failed_login.patterns(profile):
        return text
    if not any(pattern.regex.search(text) for pattern in failed_login.patterns(profile) if pattern.kind == "failed"):
        return text
    key = pseudonym.key_for(root_path())
    login = getattr(auth, "login", None)
    return failed_login.pseudonymize_failed_logins(
        text, profile, pseudonym=key.user, known_accounts=snapshot_accounts(auth, profile),
        netops_logins=(login,) if isinstance(login, str) and login else ()).text
