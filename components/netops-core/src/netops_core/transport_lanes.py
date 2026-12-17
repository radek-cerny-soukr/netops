"""Pure rules of the SSH connection lanes, the host-key line cache, target resolution and transport timing.

The mechanism stays in the role: the sub-processes (the resolver), the locks, the lane files with `flock` and the cache
of host keys with its lock are the role's state and IPC (`H/engine`). The role calls the functions below for every
decision it has to make: how long to wait, whether a stored start time is valid, whether a lane file is safe, whether
a cached key line has expired and which entry gives way. Nothing here starts a process, takes a lock, opens a file or
reads a clock; the clock and the budget-aware read timeout come in as arguments.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import struct

from . import legacy_ssh

TRANSPORT_EXEC = "exec"
TRANSPORT_PTY = "pty"

SSH_READ_TIMEOUT_SECONDS = 60.0
SSH_LOGIN_TIMEOUT_SECONDS = 20.0
HOST_KEY_SCAN_TIMEOUT_SECONDS = 10.0
HOST_KEY_PROBE_TIMEOUT_SECONDS = 5.0
# Leave one full SSH read and five seconds for the response under the stdio proxy's 300-second limit.
SSH_READ_CALL_SECONDS = 295.0
LANE_WAIT_SECONDS = SSH_READ_CALL_SECONDS - SSH_READ_TIMEOUT_SECONDS
HOST_KEY_CACHE_TTL_SECONDS = 600.0
HOST_KEY_CACHE_MAX_ENTRIES = 64


def check_transport_mapping(platforms, transports, preamble, spacing) -> None:
    """Refuse a transport mapping of the role that does not cover exactly the role's platforms.

    The tables belong to the role (and to the Fortinet plugin for the connection spacing); this module holds the
    mechanism only.
    """
    if (
        set(transports) != set(platforms)
        or set(transports.values()) - {TRANSPORT_EXEC, TRANSPORT_PTY}
        or set(preamble) - set(transports)
        or any(transports[platform] != TRANSPORT_EXEC for platform in preamble)
        or set(spacing) - set(transports)
        or any(
            isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds < 0
            for seconds in spacing.values()
        )
    ):
        raise RuntimeError("SSH transport mapping is incomplete or invalid")


def refused_host_key_algorithms(profile) -> list[str]:
    """Host key algorithms the legacy profile leaves disabled; the profile data stays in `legacy_ssh`."""
    enabled = {
        option.partition("+")[2]
        for option in legacy_ssh.openssh_options(profile)
        if option.startswith("HostKeyAlgorithms=+")
    }
    every = {
        option.partition("+")[2]
        for name in legacy_ssh.PROFILES
        for option in legacy_ssh.OPENSSH_OPTIONS[name]
        if option.startswith("HostKeyAlgorithms=+")
    }
    return sorted(every - enabled)


def legacy_ssh_required_message(alias: str, profile) -> str:
    names = ", ".join(refused_host_key_algorithms(profile))
    return (
        f'target "{alias}" offers no SSH host key or key exchange algorithm '
        f"enabled by default; for a target which offers only {names} host keys set "
        f'"legacy_ssh": "rsa-sha1" in its inventory.json entry, which allows them '
        f"for that device alone; a target which also offers only SHA-1 key exchange "
        f'needs "legacy_ssh": "rsa-sha1-dh14", which adds diffie-hellman-group14-sha1 '
        f"and nothing else for that device alone."
    )


class DeviceCredential:
    """The credential-store handle the shared SSH code expects, built from the envelope secret."""

    __slots__ = ("kind", "login", "_secret")

    def __init__(self, auth) -> None:
        self.kind = auth.credential_kind
        self.login = auth.login
        self._secret = auth.secret

    def use(self) -> str:
        return self._secret

    def __repr__(self) -> str:
        return f"<DeviceCredential {self.kind}>"

    __str__ = __repr__




def resolve_target_ipv4(host, *, refuse, allows_address, require_dns, lookup) -> tuple[str, ...]:
    """Sorted IPv4 addresses of the target; `refuse` is the role's egress error class.

    `lookup(host)` is the role's resolver (the call itself, and the sub-process that bounds it, belong to the role)
    and returns `getaddrinfo` rows."""
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        require_dns()
        rows = lookup(host)
        addresses = tuple(sorted({str(ipaddress.ip_address(row[4][0])) for row in rows}))
    else:
        if parsed.version != 4:
            raise refuse("only IPv4 target addresses are supported")
        addresses = (str(parsed),)
    if not addresses:
        raise refuse("target did not resolve to an IPv4 address")
    if any(not allows_address(address) for address in addresses):
        raise refuse("resolved target address is outside the egress allowlist")
    return addresses


# ---- connection lanes: waiting and the stored start time -----------------------------------------------------------

def lane_directory_name(prefix: str, uid: int) -> str:
    """Name of the private lane directory of one user under the temporary directory."""
    return "%s-%d" % (prefix, uid)


def lane_file_name(address: str, port: int) -> str:
    """Name of the persistent lock file of one (address, port) lane."""
    return hashlib.sha256(json.dumps([address, port]).encode()).hexdigest() + ".lane"


def check_lane_directory(owner: int, mode: int, euid: int) -> None:
    """The lane directory must belong to this user and be private (`mode` is the permission bits)."""
    if owner != euid or mode != 0o700:
        raise ValueError("SSH lane directory is unsafe")


def check_lane_file(regular: bool, links: int, owner: int, mode: int, euid: int) -> None:
    """The lane file must be a private regular file of this user without other links."""
    if not regular or links != 1 or owner != euid or mode != 0o600:
        raise ValueError("SSH lane file is unsafe")


def wait_step(deadline: float, seconds: float, now: float, read_timeout=lambda seconds: seconds) -> float:
    """The next wait step for a busy lane: bounded by the lane deadline and by the call budget (`read_timeout`).

    `now` is the monotonic time of the caller; an exhausted deadline is the `TimeoutError` of a busy lane."""
    left = deadline - now
    if left <= 0:
        raise TimeoutError("SSH connection lane is busy")
    return read_timeout(min(seconds, left))


def stored_start(saved: bytes) -> float | None:
    """The start time kept in the lane file, or None when nothing is kept yet; a damaged value is refused."""
    if not saved:
        return None
    if len(saved) != 8:
        raise ValueError("SSH lane timestamp is invalid")
    previous, = struct.unpack("!d", saved)
    if not math.isfinite(previous) or previous < 0:
        raise ValueError("SSH lane timestamp is invalid")
    return previous


def encoded_start(started: float) -> bytes:
    """The bytes the lane file keeps for a start time."""
    return struct.pack("!d", started)


def spacing_wait(previous: float | None, spacing: float, now: float) -> float:
    """Seconds that remain before the next connection start may follow the stored one (0.0 when none)."""
    if previous is None:
        return 0.0
    return max(0.0, previous + spacing - now)


def check_spacing_fits(wait: float, allowed: float) -> None:
    """The spacing wait must fit into the remaining read time (`allowed` is `wait_step` for `wait`)."""
    if allowed < wait:
        raise TimeoutError("connection spacing exceeds the remaining read time")


# ---- host-key line cache: expiry and eviction ----------------------------------------------------------------------

def host_key_expiry(now: float, ttl: float = HOST_KEY_CACHE_TTL_SECONDS) -> float:
    """The moment at which a line cached now expires."""
    return now + ttl


def host_key_entry_expired(expires: float, now: float) -> bool:
    """A cached line is gone from the moment `now` reaches its expiry."""
    return expires <= now


def host_key_eviction(entries, key, max_entries: int = HOST_KEY_CACHE_MAX_ENTRIES):
    """The key of the entry that gives way when `key` is stored, or None. `entries` maps key -> (expiry, line)."""
    if key not in entries and len(entries) >= max_entries:
        return min(entries, key=lambda item: entries[item][0])
    return None
