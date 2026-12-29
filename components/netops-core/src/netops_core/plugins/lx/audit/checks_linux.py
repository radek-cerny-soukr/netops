"""Linux host checks for the Auditor taxonomy (catalog `linux`).

Every check reads only the redacted sources of an l1_linux snapshot. A source that is absent,
refused or unknown leaves the rule `not-evaluated` with the cause; the package rules read the Debian
tools or, on Fedora, dnf5, and stay `not-evaluated` on every other distribution instead of guessing.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

from netops_core.rules import EVALUATED, NOT_EVALUATED, Check, section_missing

from .l1_linux import CONTENT, FAMILY_DEBIAN, REDACTED, RSYSLOG_FILE, sshd_settings

STATE_REASONS = {"denied": "access-denied", "command-missing": "command-unavailable",
                 "file-missing": "file-missing", "other": "unproven"}
NOLOGIN_SHELLS = frozenset({"", "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false",
                            "/bin/sync", "/usr/bin/sync", "/sbin/halt", "/usr/sbin/halt",
                            "/sbin/shutdown", "/usr/sbin/shutdown"})
SUDO_GROUPS = ("sudo", "wheel", "admin")
HOST_ROLES = frozenset({"router", "hypervisor", "container-host"})
WEAK = {
    "ciphers": frozenset({"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc",
                          "arcfour", "arcfour128", "arcfour256", "rijndael-cbc@lysator.liu.se"}),
    "macs": frozenset({"hmac-md5", "hmac-md5-96", "hmac-ripemd160", "hmac-sha1-96", "umac-64@openssh.com",
                       "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
                       "hmac-ripemd160-etm@openssh.com", "hmac-sha1-96-etm@openssh.com",
                       "umac-64-etm@openssh.com"}),
    "kexalgorithms": frozenset({"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                                "diffie-hellman-group-exchange-sha1"}),
}
CLIENT_ALIVE_LIMIT_SECONDS = 600
MAX_AUTH_TRIES = 4
APT_LIST_MAX_AGE_SECONDS = 7 * 86400
CLEARTEXT_PORTS = {("tcp", 21): "ftp", ("tcp", 23): "telnet", ("tcp", 512): "rexec", ("tcp", 513): "rlogin",
                   ("tcp", 514): "rsh", ("udp", 69): "tftp"}
CLEARTEXT_PROCESSES = frozenset({"telnetd", "in.telnetd", "vsftpd", "proftpd", "pure-ftpd", "in.ftpd",
                                 "tftpd", "in.tftpd", "in.rshd", "in.rlogind", "in.rexecd"})
# Processes that hold a socket for another program (inetd, systemd socket activation, BusyBox
# applets): only for these, or when ss names no process, does the port alone name the service.
# Another named process owns the port: rsyslogd on tcp/514 is a syslog receiver, not rsh.
CLEARTEXT_LAUNCHERS = frozenset({"inetd", "xinetd", "systemd", "busybox"})
# apt list --upgradable in the C locale: a heading, then one line per package.
APT_LISTING = frozenset({"Listing...", "Listing... Done"})
APT_UPGRADABLE = re.compile(r"[^/\s]+/(\S+) \S+ \S+ \[upgradable from: [^\]]*\]")
# apt-daily-upgrade.timer starts unattended-upgrade; disabled or masked, nothing installs updates.
APT_UPGRADE_TIMER = "apt-daily-upgrade.timer"
DNF_TIMERS = ("dnf5-automatic.timer", "dnf-automatic.timer")
DNF_ON, DNF_OFF = frozenset({"1", "yes", "true", "on"}), frozenset({"0", "no", "false", "off"})
# The answers of `dnf needs-restarting -r` (dnf5) by exit status; status 1 is also a failure.
DNF_NO_REBOOT, DNF_REBOOT = "Reboot should not be necessary.", "Reboot is required to fully utilize these updates."
NTP_OTHER = frozenset({"ntp.service", "ntpd.service", "ntpsec.service", "openntpd.service"})


@dataclass(frozen=True)
class Result:
    gap: str = ""
    hits: tuple = ()


def _hit(tree, source, object_key, **evidence):
    item = tree.source(source)
    return {"section": source, "object_key": object_key, "line": item.line if item is not None else 0,
            "evidence": evidence}


def _gap(tree, *names):
    for name in names:
        item = tree.source(name)
        if item is None:
            return section_missing(name)
        if item.state != CONTENT:
            return "%s: %s" % (STATE_REASONS[item.state], name)
    return ""


# The checks of this module in declaration order; the Auditor's rule engine takes them through checks() (registry
# layer "audit.checks_linux").
_recorded = []


def checks():
    return tuple(_recorded)


def _register(name, applies=None):
    def register(probe):
        def status(tree, context):
            result = probe(tree, context)
            return (NOT_EVALUATED, result.gap) if result.gap else (EVALUATED, "")

        def findings(tree, context):
            result = probe(tree, context)
            return () if result.gap else result.hits

        # Every Linux rule keeps its own coverage: an offline file is judged like a collection.
        _recorded.append(Check("linux_" + name, findings, audit_context=True, status=status, applies=applies,
                               offline_scope=lambda tree: True))
        return probe
    return register


def _intent(name):
    return lambda intent: name in intent


# --- SSH daemon -----------------------------------------------------------------------------------

def _last(values, key):
    found = values.get(key)
    return found[-1].lower() if found else None


def _number(value):
    return int(value) if value is not None and re.fullmatch(r"[0-9]{1,12}", value) else None


@_register("ssh_root_login")
def ssh_root_login(tree, context):
    gap = _gap(tree, "sshd")
    if gap:
        return Result(gap)
    value = _last(sshd_settings(tree.source("sshd")), "permitrootlogin")
    if value == "yes":
        return Result(hits=(_hit(tree, "sshd", "permitrootlogin", state="yes"),))
    if value in ("prohibit-password", "without-password", "forced-commands-only"):
        # A Proxmox VE cluster needs root key login between its nodes.
        if tree.identity.pve or context.intent.get("ssh_root_key_login_allowed") is True:
            return Result()
        return Result(hits=(_hit(tree, "sshd", "permitrootlogin", state=value),))
    if value == "no":
        return Result()
    return Result("unproven: sshd permitrootlogin")


def _first_factors(value):
    """Methods that may start an authentication: AuthenticationMethods `any`, or the first of each list."""
    if value == "any":
        return None
    return {chain.split(",")[0].split(":")[0] for chain in value.split()}


@_register("ssh_password_auth")
def ssh_password_auth(tree, context):
    gap = _gap(tree, "sshd")
    if gap:
        return Result(gap)
    values = sshd_settings(tree.source("sshd"))
    password = _last(values, "passwordauthentication")
    interactive = _last(values, "kbdinteractiveauthentication") or _last(values, "challengeresponseauthentication")
    pam = _last(values, "usepam")
    methods = _last(values, "authenticationmethods")
    if password not in ("yes", "no") or interactive not in (None, "yes", "no") or not methods:
        return Result("unproven: sshd password authentication")
    if context.intent.get("ssh_password_auth_allowed") is True:
        return Result()
    # sshd -T prints `authenticationmethods any` unless lists are required. A password that only
    # follows another method (publickey,password) cannot be tried without that method.
    first = _first_factors(methods)
    hits = []
    if password == "yes" and (first is None or "password" in first):
        hits.append(_hit(tree, "sshd", "passwordauthentication", state="yes"))
    # Keyboard-interactive asks for a password through PAM on Linux.
    if interactive == "yes" and pam == "yes" and (first is None or "keyboard-interactive" in first):
        hits.append(_hit(tree, "sshd", "kbdinteractiveauthentication", state="yes"))
    return Result(hits=tuple(hits))


@_register("ssh_weak_crypto")
def ssh_weak_crypto(tree, context):
    gap = _gap(tree, "sshd")
    if gap:
        return Result(gap)
    values = sshd_settings(tree.source("sshd"))
    hits = []
    for key, weak in WEAK.items():
        listed = _last(values, key)
        if listed is None:
            return Result("unproven: sshd " + key)
        found = sorted(set(listed.split(",")) & weak)
        if found:
            hits.append(_hit(tree, "sshd", key, count=len(found), algorithms=",".join(found)))
    return Result(hits=tuple(hits))


@_register("ssh_client_alive")
def ssh_client_alive(tree, context):
    """Dead-peer detection, not an idle limit: a client that answers keepalives stays connected."""
    gap = _gap(tree, "sshd")
    if gap:
        return Result(gap)
    values = sshd_settings(tree.source("sshd"))
    interval = _number(_last(values, "clientaliveinterval"))
    count = _number(_last(values, "clientalivecountmax"))
    if interval is None or count is None:
        return Result("unproven: sshd client alive settings")
    if interval == 0 or count == 0:
        return Result(hits=(_hit(tree, "sshd", "clientalive", seconds=0, state="disabled"),))
    if interval * count > CLIENT_ALIVE_LIMIT_SECONDS:
        return Result(hits=(_hit(tree, "sshd", "clientalive", seconds=interval * count, state="too-long"),))
    return Result()


@_register("ssh_max_auth_tries")
def ssh_max_auth_tries(tree, context):
    gap = _gap(tree, "sshd")
    if gap:
        return Result(gap)
    tries = _number(_last(sshd_settings(tree.source("sshd")), "maxauthtries"))
    if tries is None:
        return Result("unproven: sshd maxauthtries")
    if tries > MAX_AUTH_TRIES:
        return Result(hits=(_hit(tree, "sshd", "maxauthtries", tries=tries),))
    return Result()


# --- packet filter --------------------------------------------------------------------------------

ACCEPT, DROP, UNPROVEN = "accept", "drop", "unproven"
ALL, NONE, SOME = "all", "none", "some"
NFT_TOKEN = re.compile(r'"[^"]*"|\{[^}]*\}|\S+')
VERDICTS = frozenset({"accept", "drop", "reject", "jump", "goto", "return", "queue", "continue"})
TCP_SERVICES = {"ssh": 22, "telnet": 23, "ftp": 21, "http": 80, "https": 443}
# Statements that neither match nor decide; their arguments are skipped.
SKIPPED = frozenset({"counter", "log", "comment", "packets", "bytes", "prefix", "level", "flags", "rate", "burst",
                     "over", "group", "notrack"})
LOG_WORDS = frozenset({"second", "minute", "hour", "day", "info", "warn", "notice", "debug", "emerg", "alert",
                       "crit", "err", "audit", "all", "ip", "tcp", "sequence", "options", "skuid", "ether"})


@dataclass(frozen=True)
class Chain:
    family: str
    table: str
    name: str
    hook: str
    policy: str
    rules: tuple
    line: int


def _nft(text):
    """Base chains and named sets of `nft list ruleset`; None when the text has an unknown shape."""
    chains, sets = [], {}
    table = chain = None
    rules, hook, policy, start = [], "", "accept", 0
    skip = 0
    collecting = None
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if collecting is not None:
            name, parts = collecting
            parts.append(line)
            skip += line.count("{") - line.count("}")
            if skip <= 0:
                body = " ".join(parts)
                found = re.search(r"elements\s*=\s*\{([^}]*)\}", body)
                sets[name] = tuple(item.strip() for item in found[1].split(",")) if found else ()
                collecting, skip = None, 0
            continue
        if skip:
            skip += line.count("{") - line.count("}")
            continue
        if table is None:
            match = re.fullmatch(r"table (ip|ip6|inet|arp|bridge|netdev) (\S+) \{", line)
            if match is None:
                return None
            table = (match[1], match[2])
            continue
        if chain is None:
            if line == "}":
                table = None
                continue
            match = re.fullmatch(r"chain (\S+) \{", line)
            if match:
                chain, rules, hook, policy, start = match[1], [], "", "accept", number
                continue
            match = re.fullmatch(r"set (\S+) \{", line)
            if match:
                collecting = ("%s %s %s" % (table[0], table[1], match[1]), [])
                skip = 1
                continue
            if line.endswith("{"):
                skip = 1
                continue
            return None
        if line == "}":
            if hook:
                chains.append(Chain(table[0], table[1], chain, hook, policy, tuple(rules), start))
            chain = None
            continue
        match = re.match(r"type \S+ hook (\S+)(?: device \S+)? priority [^;]+;(?:\s*policy (accept|drop);)?", line)
        if match:
            hook, policy = match[1], match[2] or "accept"
            continue
        rules.append((number, line, table))
    if table is not None or chain is not None or collecting is not None:
        return None
    return chains, sets


def _networks(value, sets, table, version):
    items = []
    if value.startswith("@"):
        name = "%s %s %s" % (table[0], table[1], value[1:])
        if name not in sets:
            return None
        items = list(sets[name])
    elif value.startswith("{"):
        items = [item.strip() for item in value.strip("{}").split(",") if item.strip()]
    else:
        items = [value]
    networks = []
    for item in items:
        try:
            network = ipaddress.ip_network(item.replace(" ", ""), strict=False)
        except ValueError:
            return None
        if network.version != version:
            return None
        networks.append(network)
    return networks


def _source_match(networks, negated, admin):
    inside = all(any(network.subnet_of(prefix) for prefix in admin if prefix.version == network.version)
                 for network in networks)
    everything = any(network.prefixlen == 0 for network in networks)
    if negated:
        return ALL if inside else NONE if everything else SOME
    return NONE if inside else ALL if everything else SOME


def _ports(value):
    items = [item.strip() for item in value.strip("{}").split(",")] if value.startswith("{") else [value]
    ports = []
    for item in items:
        if item in TCP_SERVICES:
            ports.append((TCP_SERVICES[item], TCP_SERVICES[item]))
            continue
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", item)
        if match is None:
            return None
        ports.append((int(match[1]), int(match[2] or match[1])))
    return ports


def _rule_match(tokens, probe, sets, table, admin):
    """The share of the probe (any source outside admin, TCP SYN to the SSH port) that a rule matches."""
    version, port = probe
    states, verdict, index = [], None, 0
    while index < len(tokens):
        word = tokens[index]
        nxt = tokens[index + 1] if index + 1 < len(tokens) else ""
        negated = nxt == "!="
        value_at = index + (2 if negated else 1)
        value = tokens[value_at] if value_at < len(tokens) else ""
        if word in VERDICTS:
            verdict = word
            break
        if word in SKIPPED or word == "limit":
            if word == "limit":
                states.append(SOME)
            index += 1
            while index < len(tokens) and (tokens[index].startswith('"') or tokens[index][:1].isdigit()
                                           or tokens[index] in ("second", "minute", "hour", "day", "packets",
                                                                "bytes", "info", "warn", "notice", "debug",
                                                                "emerg", "alert", "crit", "err", "audit")):
                index += 1
            continue
        if word in ("iif", "iifname"):
            local = value.strip('"') == "lo"
            states.append((NONE if local else SOME) if not negated else (ALL if local else SOME))
            index = value_at + 1
            continue
        if word in ("ip", "ip6") and nxt in ("saddr", "daddr", "protocol", "nexthdr"):
            family = 4 if word == "ip" else 6
            field = nxt
            negated = index + 2 < len(tokens) and tokens[index + 2] == "!="
            value = tokens[index + (3 if negated else 2)] if index + (3 if negated else 2) < len(tokens) else ""
            index += 4 if negated else 3
            if family != version:
                states.append(NONE)
            elif field == "saddr":
                networks = _networks(value, sets, table, version)
                if networks is None:
                    return None, None
                states.append(_source_match(networks, negated, admin))
            elif field == "daddr":
                states.append(SOME)
            else:
                names = set(value.strip("{}").replace(",", " ").split())
                states.append(ALL if ("tcp" in names) != negated else NONE)
            continue
        if word in ("tcp", "th") and nxt in ("dport", "sport"):
            field = nxt
            negated = index + 2 < len(tokens) and tokens[index + 2] == "!="
            value = tokens[index + (3 if negated else 2)] if index + (3 if negated else 2) < len(tokens) else ""
            index += 4 if negated else 3
            if field == "sport":
                states.append(SOME)
                continue
            ports = _ports(value)
            if ports is None:
                return None, None
            hit = any(low <= port <= high for low, high in ports)
            states.append(ALL if hit != negated else NONE)
            continue
        if word in ("udp", "icmp", "icmpv6", "sctp", "udplite"):
            states.append(NONE)
            break
        if word == "meta" and nxt in ("l4proto", "nfproto"):
            negated = index + 2 < len(tokens) and tokens[index + 2] == "!="
            value = tokens[index + (3 if negated else 2)] if index + (3 if negated else 2) < len(tokens) else ""
            index += 4 if negated else 3
            names = set(value.strip("{}").replace(",", " ").split())
            wanted = "tcp" if nxt == "l4proto" else ("ipv4" if version == 4 else "ipv6")
            states.append(ALL if (wanted in names) != negated else NONE)
            continue
        if word == "ct" and nxt == "state":
            negated = index + 2 < len(tokens) and tokens[index + 2] == "!="
            value = tokens[index + (3 if negated else 2)] if index + (3 if negated else 2) < len(tokens) else ""
            index += 4 if negated else 3
            names = set(value.strip("{}").replace(",", " ").split())
            states.append(ALL if ("new" in names) != negated else NONE)
            continue
        return None, None
    if verdict is None:
        return NONE, None
    if NONE in states:
        return NONE, verdict
    return (SOME if SOME in states else ALL), verdict


def _chain_result(chain, probe, sets, admin):
    for _number, line, table in chain.rules:
        tokens = NFT_TOKEN.findall(line)
        share, verdict = _rule_match(tokens, probe, sets, table, admin)
        if share is None:
            return UNPROVEN
        if share == NONE or verdict is None:
            continue
        if verdict == "accept":
            return ACCEPT
        if verdict in ("drop", "reject"):
            if share == ALL:
                return DROP
            return UNPROVEN
        return UNPROVEN
    return DROP if chain.policy == "drop" else ACCEPT


def _unconditional_deny(line):
    """A rule that only counts or logs before it drops every packet that reaches it."""
    tokens = NFT_TOKEN.findall(line)
    verdict = next((index for index, word in enumerate(tokens) if word in VERDICTS), None)
    if verdict is None or tokens[verdict] not in ("drop", "reject"):
        return False
    return all(word in SKIPPED or word in LOG_WORDS or word.startswith('"') or word[:1].isdigit()
               for word in tokens[:verdict])


def _legacy(tree):
    """Legacy iptables INPUT state: (in use, filters, default deny), or None when unknown.

    Only the filter table counts, and a DROP or REJECT counts when INPUT reaches its chain through
    jumps. A firewall service that runs without host rules filters nothing: Proxmox VE with the
    host firewall off leaves INPUT jumping to an empty PVEFW-INPUT chain.
    """
    item = tree.source("iptables-legacy")
    if item is None:
        return None
    if item.state in ("command-missing", "file-missing"):
        return False, False, False
    if item.state != CONTENT:
        return None
    in_use = any(line.startswith("*") for line in item.lines)
    table, chains, policies = "", {}, {}
    for line in item.lines:
        if line.startswith("*"):
            table = line[1:].strip()
        elif table != "filter":
            continue
        elif line.startswith(":"):
            name, _, rest = line[1:].partition(" ")
            policies[name] = rest.split()[0] if rest.split() else ""
            chains.setdefault(name, [])
        elif line.startswith("-A "):
            words = line.split()
            if len(words) > 1:
                chains.setdefault(words[1], []).append(line)
    reached, pending = set(), ["INPUT"]
    while pending:
        name = pending.pop()
        if name in reached:
            continue
        reached.add(name)
        for line in chains.get(name, ()):
            target = re.search(r"\s-[jg]\s+(\S+)", line)
            if target and target[1] in chains:
                pending.append(target[1])
    deny = policies.get("INPUT") == "DROP"
    filters = deny or any(re.search(r"-j (DROP|REJECT)\b", line) for name in sorted(reached)
                          for line in chains.get(name, ()))
    return in_use, filters, deny


def _pve_firewall(tree):
    """The Proxmox VE firewall service runs; whether it filters the host shows only in its rules."""
    item = tree.source("pve-firewall")
    if not tree.identity.pve or item is None or item.state != CONTENT:
        return False
    return any(re.search(r"\benabled/running\b", line) for line in item.lines)


def _input_chains(tree):
    gap = _gap(tree, "nft")
    if gap:
        return gap, None
    parsed = _nft(tree.source("nft").text)
    if parsed is None:
        return "unproven: nft ruleset", None
    return "", parsed


@dataclass(frozen=True)
class Backend:
    """Input filtering of one backend: (filters, default deny), each None when the backend is unreadable."""
    gap: str
    filters: bool | None
    deny: bool | None


def _backends(tree):
    """nftables and legacy iptables. A positive answer of one backend stands even when the other is
    unreadable: both hooks see every packet, so a drop in either one is final."""
    gap, parsed = _input_chains(tree)
    if gap:
        nft = Backend(gap, None, None)
    else:
        inputs = [chain for chain in parsed[0] if chain.hook == "input"]
        nft = Backend("", any(chain.policy == "drop" or any(re.search(r"\b(drop|reject)\b", line)
                                                             for _, line, _ in chain.rules) for chain in inputs),
                      any(chain.policy == "drop" or chain.rules and _unconditional_deny(chain.rules[-1][1])
                          for chain in inputs))
    legacy = _legacy(tree)
    if legacy is None:
        old = Backend(_gap(tree, "iptables-legacy") or "unproven: iptables-legacy", None, None)
    else:
        old = Backend("", legacy[1], legacy[2])
    return nft, old


@_register("firewall_none")
def firewall_none(tree, context):
    nft, legacy = _backends(tree)
    if nft.filters or legacy.filters:
        return Result()
    if nft.gap or legacy.gap:
        return Result(nft.gap or legacy.gap)
    return Result(hits=(_hit(tree, "nft", "input", state="no-input-filter"),))


@_register("input_accept_any")
def input_accept_any(tree, context):
    nft, legacy = _backends(tree)
    if nft.deny or legacy.deny:
        return Result()
    if nft.gap or legacy.gap:
        return Result(nft.gap or legacy.gap)
    if not (nft.filters or legacy.filters):
        return Result()  # No input filtering at all is linux.l3.firewall-none.
    inputs = [chain for chain in _input_chains(tree)[1][0] if chain.hook == "input"]
    if _pve_firewall(tree):
        # The host rules of Proxmox VE end in its own chains; their input policy is not read here.
        return Result("unproven: Proxmox VE firewall policy")
    return Result(hits=(_hit(tree, "nft", "input", state="default-accept", chains=len(inputs)),))


def _listen(values):
    families = set()
    for address in values.get("listenaddress", ()):
        host = address.rsplit(":", 1)[0] if not address.startswith("[") else address.split("]")[0] + "]"
        if host in ("0.0.0.0", "*"):
            families.add(4)
        elif host == "[::]":
            families.add(6)
    return families


@_register("ssh_listen_scope", applies=_intent("management_prefixes"))
def ssh_listen_scope(tree, context):
    gap = _gap(tree, "sshd")
    if gap:
        return Result(gap)
    values = sshd_settings(tree.source("sshd"))
    families = _listen(values)
    ports = [_number(port) for port in values.get("port", ())]
    if not values.get("listenaddress") or not ports or None in ports:
        return Result("unproven: sshd listen addresses")
    if not families:
        return Result()
    gap, parsed = _input_chains(tree)
    if gap:
        return Result(gap)
    chains, sets = parsed
    legacy = _legacy(tree)
    if legacy is None or legacy[0] or _pve_firewall(tree):
        return Result("unproven: firewall rules outside nftables")
    if any(chain.hook in ("ingress", "prerouting") for chain in chains):
        return Result("unproven: filtering before the input hook")
    admin = [ipaddress.ip_network(prefix) for prefix in context.intent["management_prefixes"]]
    open_paths = []
    for version in sorted(families):
        relevant = [chain for chain in chains if chain.hook == "input"
                    and chain.family in (("ip", "inet") if version == 4 else ("ip6", "inet"))]
        for port in ports:
            results = {_chain_result(chain, (version, port), sets, admin) for chain in relevant}
            if DROP in results:
                continue
            if UNPROVEN in results:
                return Result("unproven: firewall rules for the SSH port")
            open_paths.append("ipv%d/%d" % (version, port))
    return Result(hits=tuple(_hit(tree, "sshd", path, state="unrestricted-source") for path in open_paths))


# --- accounts and sudo ----------------------------------------------------------------------------

def _passwd(tree):
    rows = []
    for line in tree.source("passwd").lines:
        parts = line.split(":")
        if len(parts) != 7:
            return None
        rows.append(parts)
    return rows


@_register("uid0")
def uid0(tree, context):
    gap = _gap(tree, "passwd")
    if gap:
        return Result(gap)
    rows = _passwd(tree)
    if rows is None:
        return Result("unproven: passwd format")
    return Result(hits=tuple(_hit(tree, "passwd", row[0], uid=0) for row in rows
                             if row[2] == "0" and row[0] != "root"))


@_register("empty_password")
def empty_password(tree, context):
    gap = _gap(tree, "passwd", "passwd-status")
    if gap:
        return Result(gap)
    rows = _passwd(tree)
    if rows is None:
        return Result("unproven: passwd format")
    empty = {row[0] for row in rows if row[1] == ""}
    for line in tree.source("passwd-status").lines:
        words = line.split()
        if len(words) < 2 or words[1] not in ("P", "PS", "NP", "L", "LK"):
            return Result("unproven: passwd status format")
        if words[1] == "NP":
            empty.add(words[0])
    return Result(hits=tuple(_hit(tree, "passwd-status", name, state="no-password") for name in sorted(empty)))


@_register("baseline_drift", applies=_intent("account_baseline"))
def baseline_drift(tree, context):
    gap = _gap(tree, "passwd", "group")
    if gap:
        return Result(gap)
    rows = _passwd(tree)
    if rows is None:
        return Result("unproven: passwd format")
    baseline = context.intent["account_baseline"]
    login_allowed = set(baseline.get("login_accounts", ()))
    sudo_allowed = set(baseline.get("sudo_accounts", ()))
    hits = [_hit(tree, "passwd", "login/" + row[0], state="login-shell") for row in rows
            if row[6] not in NOLOGIN_SHELLS and row[0] not in login_allowed]
    groups = {}
    for line in tree.source("group").lines:
        parts = line.split(":")
        if len(parts) != 4:
            return Result("unproven: group format")
        groups[parts[0]] = (parts[2], [member for member in parts[3].split(",") if member])
    members = set()
    for name in SUDO_GROUPS:
        if name in groups:
            gid, listed = groups[name]
            members.update(listed)
            members.update(row[0] for row in rows if row[3] == gid)
    hits.extend(_hit(tree, "group", "sudo/" + name, state="administrator") for name in sorted(members - sudo_allowed))
    return Result(hits=tuple(hits))


SUDO_TAG = re.compile(r"\s*([A-Z_]+):")


def _sudoers(text):
    """Joined logical lines of a flattened sudoers text."""
    lines, pending = [], ""
    for raw in text.split("\n"):
        line = raw.rstrip()
        if pending:
            line = pending + " " + line.lstrip()
            pending = ""
        if line.endswith("\\"):
            pending = line[:-1]
            continue
        lines.append(line.strip())
    if pending:
        lines.append(pending.strip())
    return [line for line in lines if line]


@_register("sudo_nopasswd_all")
def sudo_nopasswd_all(tree, context):
    gap = _gap(tree, "sudoers")
    if gap:
        return Result(gap)
    exempt = set(context.intent.get("sudo_nopasswd_accounts", ()))
    lines = _sudoers(tree.source("sudoers").text)
    aliases, unauthenticated = {}, set()
    for line in lines:
        if re.match(r"[@#]include", line):
            return Result("unproven: sudoers includes")
        if line.startswith("#"):
            continue
        match = re.match(r"Cmnd_Alias\s+(.*)$", line)
        if match:
            for part in match[1].split(":"):
                name, _, commands = part.partition("=")
                aliases[name.strip()] = [item.strip() for item in commands.split(",")]
            continue
        match = re.match(r"Defaults(?::(\S+))?\s+(.*)$", line)
        if match and "!authenticate" in match[2].replace(" ", "").split(","):
            unauthenticated.update(match[1].split(",") if match[1] else ("*",))

    def everything(command, seen=()):
        if command == "ALL":
            return True
        return command in aliases and command not in seen and any(
            everything(item, (*seen, command)) for item in aliases[command])

    principals = set()
    for line in lines:
        if line.startswith(("#", "Defaults", "Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias")):
            continue
        left, separator, right = line.partition("=")
        if not separator or len(left.split()) < 2:
            return Result("unproven: sudoers user specification")
        users = [user.strip() for user in left.rsplit(None, 1)[0].split(",") if user.strip()]
        # Runas lists may hold "ALL : ALL"; a later " : Host_list =" part repeats a specification.
        groups = re.split(r"\s:\s", re.sub(r"\([^)]*\)", "", right))
        for position, group in enumerate(groups):
            commands = group.partition("=")[2] if position else group
            nopasswd = any(user in unauthenticated or "*" in unauthenticated for user in users)
            for item in commands.split(","):
                while True:
                    tag = SUDO_TAG.match(item)
                    if tag is None:
                        break
                    if tag[1] == "NOPASSWD":
                        nopasswd = True
                    elif tag[1] == "PASSWD":
                        nopasswd = False
                    item = item[tag.end():]
                if nopasswd and everything(item.strip()):
                    principals.update(users)
    return Result(hits=tuple(_hit(tree, "sudoers", name, state="nopasswd-all")
                             for name in sorted(principals - exempt)))


@_register("sudo_unsafe_dropin")
def sudo_unsafe_dropin(tree, context):
    gap = _gap(tree, "sudoers-files")
    if gap:
        return Result(gap)
    hits = []
    for line in tree.source("sudoers-files").lines:
        words = line.split()
        if len(words) < 11 or not re.fullmatch(r"[-dlcbps][-rwxsStT]{9}[.+]?", words[2]):
            return Result("unproven: sudoers file listing")
        mode, owner, path = words[2], words[4], " ".join(words[10:])
        name = path.rsplit("/", 1)[-1]
        if path.startswith("/etc/sudoers.d/") and ("." in name or name.endswith("~")):
            continue  # sudo skips these names in an included directory
        writable = mode[5] == "w" or mode[8] == "w"
        if owner != "root" or writable:
            hits.append(_hit(tree, "sudoers-files", path, owner=owner, mode=mode[:10]))
    return Result(hits=tuple(hits))


# --- time -----------------------------------------------------------------------------------------

def _running(tree):
    return {line.split()[0] for line in tree.source("running").lines if line.split()}


def _keyed(tree, name):
    values = {}
    for line in tree.source(name).lines:
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    return values


@dataclass(frozen=True)
class _TimeSources:
    daemon: str
    servers: tuple[str, ...] = ()
    selected_name: str = ""
    selected_address: str = ""
    local_clocks: tuple[str, ...] = ()


CHRONY_HEADER = "MS Name/IP address Stratum Poll Reach LastRx Last sample"
CHRONY_SAMPLE = r"\d+(?:[num]?s|\.\ds|[mhdy])"
CHRONY_ROW = re.compile(
    r"(?P<mode>[\^=#])[*+?x~-]\s+(?P<source>\S+)\s+"
    r"(?:[0-9]|1[0-6])\s+-?\d+\s+[0-3]?[0-7]{1,2}\s+"  # Stratum, Poll, octal Reach
    r"(?:-|\d+[mhdy]?)\s+"  # LastRx
    rf"[+-]{CHRONY_SAMPLE}\[\s*[+-]{CHRONY_SAMPLE}\]\s+\+/-\s+{CHRONY_SAMPLE}\s*",
    re.ASCII,
)


def _chrony_sources(lines):
    """Only a complete chronyc -n sources table can prove presence or absence."""
    if lines and lines[0].startswith("210 "):
        # Older chronyc reports the number of sources before the column header.
        if lines[0].strip() != f"210 Number of sources = {len(lines) - 3}":
            return None
        lines = lines[1:]
    if len(lines) < 2 or " ".join(lines[0].split()) != CHRONY_HEADER or lines[1].strip() != "=" * 79:
        return None
    servers, clocks = [], []
    for line in lines[2:]:
        row = CHRONY_ROW.fullmatch(line)
        if not row:
            return None
        source = row["source"]
        if row["mode"] == "#":
            if not re.fullmatch(r"[!-~]{1,4}", source):
                return None
            clocks.append(source)
        else:
            if _address(source) is None:
                return None
            servers.append(source)
    return _TimeSources("chrony", tuple(servers), local_clocks=tuple(clocks))


def _time_sources(tree):
    """Keep the current selection separate from the configured sources."""
    gap = _gap(tree, "running")
    if gap:
        return gap, None
    running = _running(tree)
    if running & {"chrony.service", "chronyd.service"}:
        gap = _gap(tree, "chrony")
        if gap:
            return gap, None
        found = _chrony_sources(tree.source("chrony").lines)
        if found is None:
            return "unproven: chronyc sources", None
        return "", found
    if "systemd-timesyncd.service" in running:
        gap = _gap(tree, "timesync")
        if gap:
            return gap, None
        values = _keyed(tree, "timesync")
        if not {"SystemNTPServers", "FallbackNTPServers"} <= values.keys():
            return "unproven: timesyncd servers", None
        primary = ("SystemNTPServers", "LinkNTPServers", "RuntimeNTPServers")
        servers = tuple(item for key in primary for item in values.get(key, "").split())
        # With primary servers, only a fallback actually selected by timesyncd matters.
        return "", _TimeSources("timesyncd", servers or tuple(values["FallbackNTPServers"].split()),
                                values.get("ServerName", ""), values.get("ServerAddress", ""))
    if running & NTP_OTHER:
        return "unproven: NTP daemon", None
    return "", _TimeSources("")


@_register("no_ntp_source")
def no_ntp_source(tree, context):
    gap, found = _time_sources(tree)
    if gap:
        return Result(gap)
    daemon = found.daemon
    if not daemon:
        return Result(hits=(_hit(tree, "running", "time-service", state="no-time-service"),))
    if not found.servers and not found.local_clocks:
        return Result(hits=(_hit(tree, daemon if daemon == "chrony" else "timesync", daemon, state="no-source"),))
    return Result()


@_register("not_synchronized")
def not_synchronized(tree, context):
    gap = _gap(tree, "timedatectl")
    if gap:
        return Result(gap)
    value = _keyed(tree, "timedatectl").get("NTPSynchronized")
    if value not in ("yes", "no"):
        return Result("unproven: NTPSynchronized")
    return Result(hits=(_hit(tree, "timedatectl", "clock", state="not-synchronized"),) if value == "no" else ())


def _address(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _server_ids(items):
    """Deduplicate by name or address, keeping the first spelling for findings."""
    names, addresses = {}, {}
    for item in items:
        if not item:
            continue
        address = _address(item)
        if address is None:
            names.setdefault(item.lower(), item)
        else:
            addresses.setdefault(address, item)
    return names, addresses


def _timesyncd_unexpected(found, expected):
    names, addresses = _server_ids((*found.servers, found.selected_name, found.selected_address))
    allowed_names, allowed_addresses = _server_ids(expected)
    unexpected = []

    # Only the selected DNS name and its reported address are known to be one server.
    # An IP literal in ServerName must not hide a different ServerAddress.
    name = found.selected_name.lower()
    address = _address(found.selected_address)
    if name in names and address in addresses:
        item = names.pop(name)
        addresses.pop(address)
        if name not in allowed_names and address not in allowed_addresses:
            unexpected.append(item)

    unresolved = False
    for servers, allowed, alternatives in ((names, allowed_names, allowed_addresses),
                                           (addresses, allowed_addresses, allowed_names)):
        unmatched = servers.keys() - allowed.keys()
        if unmatched and alternatives:
            unresolved = True
        else:
            unexpected.extend(servers[key] for key in unmatched)
    # A proven violation stands even if another source would require a DNS lookup.
    if unresolved and not unexpected:
        return None
    return sorted(unexpected)


@_register("unexpected_server", applies=_intent("ntp_servers"))
def unexpected_server(tree, context):
    gap, found = _time_sources(tree)
    if gap:
        return Result(gap)
    daemon, sources = found.daemon, found.servers
    expected = context.intent["ntp_servers"]
    if daemon == "chrony":
        # chronyc -n prints addresses; a name in the intent cannot be compared offline.
        if any(_address(item) is None for item in expected):
            return Result("unproven: ntp_servers names on a chrony host")
        allowed = {_address(item) for item in expected}
        unexpected = sorted({item for item in sources if _address(item) not in allowed})
    else:
        unexpected = _timesyncd_unexpected(found, expected)
        if unexpected is None:
            return Result("unproven: timesyncd name and address comparison")
    source = "chrony" if daemon == "chrony" else "timesync"
    return Result(hits=tuple(_hit(tree, source, item, state="unexpected-server") for item in unexpected))


# --- logging --------------------------------------------------------------------------------------

RSYSLOG_MAIN = "/etc/rsyslog.conf"
# The preprocessor strips indentation on continuation lines before the lexer
# sees them. Match a selector only at the start of the resulting logical line.
RSYSLOG_PRIORITY = r"[\w*,]+\.!?=?[\w*]+"
RSYSLOG_FILTER = re.compile(
    rf"^[ \t]*(?:({RSYSLOG_PRIORITY}(?:[;,]{RSYSLOG_PRIORITY})*;?)(?=\s|[{{@:/&~])"
    r'|:\$?[\w-]+[ \t]*,[ \t]*!?\w+[ \t]*,[ \t]*"(?:\\.|[^"\\])*")', re.M)
RSYSLOG_DIRECTIVE = re.compile(r"(\$[a-zA-Z][^\n]*)")
RSYSLOG_TOKEN = re.compile(
    r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`'''
    r"|#[^\n]*|/\*.*?\*/|/\*|\n|[^\S\n]+"
    r"|(?:@@?(?:\([^()\s]*\))?|:om\w+:)[^\s#{}]*"
    r'''|[^\s#(){}="'`\\&;/]+|.''', re.S | re.M | re.I)
RSYSLOG_TARGET = r"(?:[\w-]+(?:\.[\w-]+)*\.?|\[[\da-fA-F:]+\])"
RSYSLOG_FORWARD = re.compile(
    rf"(?:@@?(?:\([^()\s]*\))?|:om(?:fwd|relp):){RSYSLOG_TARGET}(?::\d+)?(?:;\S+)?", re.I)
# These names can be separated from their opening parenthesis by a newline.
RSYSLOG_OBJECTS = frozenset({
    "main_queue", "timezone", "parser", "global", "template", "ruleset", "property", "constant",
    "input", "module", "lookup_table", "dyn_stats", "percentile_stats", "include", "action",
    "reload_lookup_table", "ratelimit",
})
RSYSLOG_EXPRESSIONS = {"if": "then", "foreach": "do", "set": ";", "reset": ";",
                       "unset": ";", "call_indirect": ";"}


_RSYSLOG_TRUNCATED = object()


def _rsyslog_source(lines):
    """Keep offsets of joined line ends and full-line comment markers for the lexer."""
    pieces, joined, markers = [], set(), set()
    offset = 0
    continued = False
    for line in lines:
        line = line.rstrip()
        if continued:
            line = line.lstrip()
        if line.startswith("#"):
            markers.add(offset)
        more = line.endswith("\\")
        if continued and not more:
            joined.add(offset + len(line))
        piece = line[:-1] if more else line + "\n"
        pieces.append(piece)
        offset += len(piece)
        continued = more
    return "".join(pieces), joined, markers


def _rsyslog_masked_string(match, markers):
    # A physical line starting with # was masked even if it closed a string and contained more commands.
    return "#" in match[0] and any(match.start() + i in markers for i, char in enumerate(match[0]) if char == "#")


def _rsyslog_commands(lines):
    """Separate expressions, object calls and line-oriented legacy actions."""
    words = []
    depth = 0
    end = ""
    pending = False
    source, joined, markers = _rsyslog_source(lines)
    pos = 0
    while pos < len(source):
        if not words and not end:
            directive = RSYSLOG_DIRECTIVE.match(source, pos)
            if directive:
                # A path such as /var/log/app/*.log cannot open a block comment here.
                yield directive[1].partition("#")[0].split()
                pos = directive.end()
                continue
            selector = RSYSLOG_FILTER.match(source, pos)
            if selector:
                if _rsyslog_masked_string(selector, markers):
                    yield _RSYSLOG_TRUNCATED
                    return
                yield ["<filter>", selector[1] or "property"]
                pos = selector.end()
                pending = True
                continue
        item = RSYSLOG_TOKEN.match(source, pos)
        pos = item.end()
        token = item[0]
        if token[0] in ('"', "'", "`"):
            # A missing closing quote may itself have been on a masked line.
            if _rsyslog_masked_string(item, markers) or (len(token) == 1 and any(i >= pos for i in markers)):
                yield _RSYSLOG_TRUNCATED
                return
        # REDACTED as a word is text that followed the end of a block comment on a commented line.
        if token in ('"', "'", "`", "\\", "/*", REDACTED):
            yield None
            return
        if token != "\n" and (token.isspace() or token.startswith(("#", "/*"))):
            continue
        key = token.lower()
        if token == "\n":
            # rsyslogd rejects a logical line that used continuation and leaves an object or expression open.
            # Newlines inside strings and block comments are part of those tokens and never reach this branch.
            waiting = len(words) == 1 and words[0].lower() in RSYSLOG_OBJECTS
            if item.start() in joined and (depth or end or waiting):
                yield _RSYSLOG_TRUNCATED
                return
            if depth or end or not words:
                continue
            if waiting or (len(words) == 1 and words[0].lower() == "call"):
                continue
            yield words
            words = []
            continue
        if end == "do" and len(words) == 1 and token != "(":
            # Unlike an if condition, the foreach binding requires parentheses.
            yield _RSYSLOG_TRUNCATED
            return
        if token in ("{", "}"):
            if depth or end or (pending and token == "}"):
                yield None
                return
            if words:
                yield words
                words = []
            yield [token]
            pending = False
            continue
        if not words:
            if key in ("else", "&"):
                yield ["<filter>", key]
                pending = True
                continue
            pending = False
            end = RSYSLOG_EXPRESSIONS.get(key, "")
        if token == "(":
            depth += 1
        elif token == ")":
            if not depth:
                # An unmatched closing delimiter cannot consume a later action.
                yield None
                words = []
                end = ""
                continue
            depth -= 1
        if end and not depth and key == end:
            if len(words) == 1:
                yield None
                return
            pending = end != ";"
            if pending:
                yield ["<filter>", end]
            if words[0].lower() == "call_indirect":
                yield words
            words = []
            end = ""
            continue
        words.append(token)
        if not end and not depth and (token == ")" or key in ("stop", "continue", "~")
                                      or (len(words) == 2 and words[0].lower() == "call")):
            yield words
            words = []
    if depth or end or pending or words:
        yield None


def _rsyslog_statements(lines):
    """Only commit evidence inside a block once its outermost brace closes."""
    block = []
    depth = 0
    for words in _rsyslog_commands(lines):
        if words is _RSYSLOG_TRUNCATED:
            # An incomplete block cannot prove forwarding. Propagate the interruption to the including file.
            yield words
            return
        if words == ["{"]:
            depth += 1
        if depth:
            block.append(words)
            if words == ["}"]:
                depth -= 1
                if not depth:
                    yield from block
                    block.clear()
        elif words == ["}"]:
            yield None
        else:
            yield words
    if depth:
        yield None


def _rsyslog_parameters(words):
    """Keep backtick delimiters to distinguish expansions from literal strings."""
    if len(words) < 3 or words[1] != "(" or words[-1] != ")":
        return None
    fields = iter(words[2:-1])
    params = {}
    for key in fields:
        key = key.lower()
        if key in params or not re.fullmatch(r"[\w.-]+", key) or next(fields, None) != "=":
            return None
        value = next(fields, "")
        if value == "[":
            values = []
            while True:
                item = next(fields, "")
                if not item.startswith(("'", '"', "`")):
                    return None
                values.append(item if item.startswith("`") else item[1:-1])
                separator = next(fields, None)
                if separator == "]":
                    break
                if separator != ",":
                    return None
            params[key] = values
        elif value.startswith(("'", '"')):
            params[key] = value[1:-1]
        elif value.startswith("`"):
            params[key] = value
        else:
            return None
    return params


def _rsyslog_forwarding(params):
    module = params.get("type")
    if not isinstance(module, str) or not re.fullmatch(r"[\w-]+", module):
        return None
    if module.lower() not in ("omfwd", "omrelp"):
        return False
    target = params.get("target", "")
    targets = [target] if isinstance(target, str) else target
    for item in targets:
        # Backticks are config-time strings. Never run or expand them in the auditor.
        if item.startswith(("`echo ", "`cat ")) and item.endswith("`") and item[1:-1].partition(" ")[2].strip():
            continue
        if not re.fullmatch(RSYSLOG_TARGET, item) and _address(item) is None:
            return None
    return True


def _rsyslog_uncertain(words):
    """An opaque, bounded command matters only if it could conceal a forwarding operation."""
    for word in words:
        key = word.lower()
        if key.startswith(("@", ":omfwd:", ":omrelp:", "$includeconfig")):
            return True
        if key in ("call", "call_indirect", "include") or key.strip("\"'") in ("omfwd", "omrelp"):
            return True
    return False


_RSYSLOG_DEFAULT = "rsyslog_defaultruleset"
_RSYSLOG_SYNTAX = "unproven: rsyslog syntax"
# In 8.2504 the first group emits messages itself. The others supply a
# default binding for input instances which have no explicit ruleset.
_RSYSLOG_PRODUCERS = {"impstats", "imklog", "immark"}
_RSYSLOG_LISTENERS = {"imdtls", "imkafka", "imrelp"}


class _RsyslogFiles:
    """Expand includes in place, keeping a single active path through the files."""

    def __init__(self, files):
        self.files = files
        self.sizes = {}
        self.root = {}
        self.gap = ""
        for path, lines in files.items():
            self.sizes[path] = len(path) + sum(len(line) + 1 for line in lines)
            directory = self.root
            *folders, name = path.split("/")[1:]
            for folder in folders:
                directory = directory.setdefault(folder, {})
                if not isinstance(directory, dict):
                    self.gap = "unproven: rsyslog file names"
                    return
            if name in directory:
                self.gap = "unproven: rsyslog file names"
                return
            directory[name] = path
        # Bound repeated inclusions and distinct wildcard scans by the size of
        # the snapshot. Never infer absence from a partially expanded script.
        self.budget = 8 * sum(self.sizes.values())

    def _children(self, directory, part):
        if not any(c in part for c in "*?["):
            if part in directory:
                yield directory[part]
            return
        self.budget -= len(directory) * (len(part) + 1)
        if self.budget < 0:
            return
        for name in sorted(directory):
            self.budget -= len(name)
            if self.budget < 0:
                return
            if name.startswith(".") and not part.startswith("."):
                continue
            if fnmatch.fnmatchcase(name, part):
                yield directory[name]

    def matches(self, pattern):
        """Glob components in load order. A matched directory includes its visible children."""
        parts = pattern.rstrip("/").split("/")[1:]
        pending = [iter([self.root])]
        while pending:
            node = next(pending[-1], None)
            index = len(pending) - 1
            if node is None:
                pending.pop()
            elif isinstance(node, dict):
                part = parts[index] if index < len(parts) else "*"
                pending.append(self._children(node, part))
            elif index > len(parts) or (index == len(parts) and not pattern.endswith("/")):
                yield node

    def statements(self):
        active = set()
        pending = [(None, iter([RSYSLOG_MAIN]))]
        while pending:
            path, stream = pending[-1]
            item = next(stream, False)
            if self.budget < 0:
                return
            if item is False:
                pending.pop()
                if path:
                    active.remove(path)
            elif path is None:
                if item in active or item not in self.files:
                    continue
                self.budget -= self.sizes[item]
                if self.budget < 0:
                    return
                active.add(item)
                pending.append((item, _rsyslog_statements(self.files[item])))
            elif item is _RSYSLOG_TRUNCATED:
                # A concealed stop or a parse failure can prevent later statements in the parent from running.
                yield None, None
                return
            else:
                command = item[0].lower() if item else ""
                params = _rsyslog_parameters(item) if command in RSYSLOG_OBJECTS else None
                enabled = (params or {}).get("config.enabled", "on")
                if not isinstance(enabled, str) or enabled.startswith("`"):
                    # Configuration-time expressions are never executed here.
                    self.gap = _RSYSLOG_SYNTAX
                    return
                if enabled != "on":
                    yield ["<disabled>", command], None
                    continue
                if command == "$includeconfig":
                    pattern = item[1] if len(item) == 2 else None
                elif command == "include":
                    pattern = (params or {}).get("file")
                else:
                    yield item, params
                    continue
                if not isinstance(pattern, str) or not pattern:
                    yield None, None
                elif any(char in pattern for char in "$`\\") or ".." in pattern.split("/"):
                    yield ["<gap>", "unproven: rsyslog include path"], None
                elif pattern not in (RSYSLOG_MAIN, "/etc/rsyslog.d") and not pattern.startswith("/etc/rsyslog.d/"):
                    yield ["<gap>", "unproven: rsyslog include outside /etc/rsyslog.d"], None
                else:
                    pending.append((None, self.matches(pattern)))


@dataclass(eq=False)
class _RsyslogScope:
    """Calls preceding the first unconditional stop or proven forwarding action."""
    calls: list[tuple[str, bool]] = field(default_factory=list)
    remote: bool = False
    stopped: bool = False
    queued: bool = False
    gap: str = ""

    def read(self, command, words, params, conditional):
        if self.stopped or self.remote:
            return
        if command in ("stop", "~"):
            self.stopped = not conditional
        elif command in ("call", "call_indirect"):
            if len(words) == 2 and (command == "call" or words[1].startswith(('"', "'"))):
                self.calls.append((words[1].strip("\"'").lower(), conditional))
            else:
                self.gap = _RSYSLOG_SYNTAX
        elif command == "action":
            found = _rsyslog_forwarding(params or {})
            if found is None:
                self.gap = _RSYSLOG_SYNTAX
            else:
                self.remote = found
        elif command.startswith(("@", ":omfwd:", ":omrelp:")):
            if len(words) == 1 and RSYSLOG_FORWARD.fullmatch(command):
                self.remote = True
            else:
                self.gap = _RSYSLOG_SYNTAX
        elif command == "<gap>":
            self.gap = words[1]
        elif not words or (not command.startswith("$") and command not in RSYSLOG_OBJECTS
                           and _rsyslog_uncertain(words)):
            self.gap = _RSYSLOG_SYNTAX


def _rsyslog_scripts(files):
    """Legacy selection is global across file boundaries. Braces have lexical scope."""
    scope = _RsyslogScope()
    rules = {_RSYSLOG_DEFAULT: scope}
    default = _RSYSLOG_DEFAULT
    bindings = set()
    modules = {}
    parents = []
    definition = None
    conditional = pending = previous = False
    for words, params in files.statements():
        command = words[0].lower() if words else ""
        if definition is not None and command != "{":
            scope.gap = _RSYSLOG_SYNTAX
            definition = None
        if command == "<filter>":
            pending |= previous if words[1] == "&" else words[1].rstrip(";") != "*.*"
            continue
        previous = pending
        pending = False
        if command == "{":
            parents.append((scope, conditional, previous))
            conditional |= previous
            if definition is not None:
                scope = definition
                definition = None
        elif command == "}":
            scope, conditional, previous = parents.pop()
        elif command == "<disabled>":
            if words[1] == "ruleset":
                definition = _RsyslogScope()
        elif command == "ruleset":
            name = (params or {}).get("name")
            if isinstance(name, str) and name and not name.startswith("`"):
                definition = rules.setdefault(name.lower(), _RsyslogScope())
                definition.queued = any(key.startswith("queue.") for key in params)
            else:
                scope.gap = _RSYSLOG_SYNTAX
                definition = _RsyslogScope()
        elif command == "$ruleset" and len(words) == 2:
            scope = rules.setdefault(words[1].lower(), _RsyslogScope())
        elif command == "$defaultruleset" and len(words) == 2:
            name = words[1].lower()
            if name in rules:
                default = name
            else:
                scope.gap = _RSYSLOG_SYNTAX
        elif command.startswith("$") and command.endswith("bindruleset") and len(words) == 2:
            bindings.add(words[1].lower())
        elif command in ("module", "input"):
            if params is None:
                scope.gap = _RSYSLOG_SYNTAX
                continue
            module = str(params.get("load" if command == "module" else "type", "")).lower()
            name = params.get("ruleset", modules.get(module))
            if name is None:
                continue
            if not isinstance(name, str) or not name:
                scope.gap = _RSYSLOG_SYNTAX
            elif command == "input" or module in _RSYSLOG_PRODUCERS:
                bindings.add(name.lower())
            elif module in _RSYSLOG_LISTENERS:
                modules[module] = name
        else:
            scope.read(command, words, params, conditional or previous)
    if definition is not None:
        scope.gap = _RSYSLOG_SYNTAX
    return rules, bindings | {default}


def _rsyslog_reachable(rules, roots):
    """A synchronous call can stop its caller. Traverse each script once, including cycles."""
    seen = set()
    gap = ""
    for name in roots:
        if name not in rules:
            gap = _RSYSLOG_SYNTAX
            continue
        stack = [(rules[name], 0)]
        while stack:
            scope, index = stack[-1]
            seen.add(scope)
            if index < len(scope.calls):
                target, conditional = scope.calls[index]
                child = rules.get(target)
                if child is not None and child not in seen:
                    stack.append((child, 0))
                    continue
                if child is None:
                    gap = _RSYSLOG_SYNTAX
                elif child.stopped and not conditional and not child.queued:
                    scope.stopped = True
                    stack.pop()
                    continue
                stack[-1] = scope, index + 1
            else:
                if scope.remote:
                    return "", True
                gap = scope.gap or gap
                stack.pop()
    return (gap, None) if gap else ("", False)


def _rsyslog(tree):
    files, unnamed = {}, []
    for line in tree.source("rsyslog").lines:
        match = RSYSLOG_FILE.fullmatch(line)
        if match:
            # Restore the actual path before matching and sorting includes.
            path = unquote(match[1][1:]) if match[1].startswith("//") else match[1]
            files.setdefault(path, []).append(match[2])
        else:
            unnamed.append(line)
    if unnamed:
        if files:
            return "unproven: rsyslog file names", None
        files[RSYSLOG_MAIN] = unnamed

    source = _RsyslogFiles(files)
    if source.gap:
        return source.gap, None
    rules, roots = _rsyslog_scripts(source)
    if source.gap:
        return source.gap, None
    if source.budget < 0:
        return "unproven: rsyslog include expansion", None
    gap, remote = _rsyslog_reachable(rules, roots)
    if unnamed and (gap or remote):
        return "unproven: rsyslog file names", None
    return gap, remote


@_register("no_remote")
def no_remote(tree, context):
    gap = _gap(tree, "running")
    if gap:
        return Result(gap)
    running = _running(tree)
    if "systemd-journal-upload.service" in running:
        return Result()
    if "rsyslog.service" in running:
        gap = _gap(tree, "rsyslog")
        if gap:
            return Result(gap)
        gap, remote = _rsyslog(tree)
        if gap:
            return Result(gap)
        if remote:
            return Result()
        return Result(hits=(_hit(tree, "rsyslog", "rsyslog", state="no-remote-target"),))
    if "syslog-ng.service" in running:
        return Result("unproven: syslog-ng configuration")
    return Result(hits=(_hit(tree, "running", "syslog", state="journal-only"),))


@_register("journald_volatile")
def journald_volatile(tree, context):
    gap = _gap(tree, "journald")
    if gap:
        return Result(gap)
    storage, section = "auto", ""
    for line in tree.source("journald").lines:
        text = line.strip()
        if text.startswith("["):
            section = text
        elif section == "[Journal]" and text.startswith("Storage="):
            storage = text.partition("=")[2].strip().lower()
    if storage == "persistent":
        return Result()
    if storage in ("volatile", "none"):
        return Result(hits=(_hit(tree, "journald", "storage", state=storage),))
    if storage != "auto":
        return Result("unproven: journald Storage")
    item = tree.source("journal-dir")
    if item is None:
        return Result(section_missing("journal-dir"))
    if item.state == CONTENT and item.lines == ("directory",):
        return Result()
    if item.state == "file-missing":
        return Result(hits=(_hit(tree, "journald", "storage", state="auto-volatile"),))
    return Result(_gap(tree, "journal-dir") or "unproven: journal-dir")


# --- SNMP -----------------------------------------------------------------------------------------

def _snmpd(tree):
    gap = _gap(tree, "running")
    if gap:
        return gap, None
    if "snmpd.service" not in _running(tree):
        return "", []
    gap = _gap(tree, "snmpd")
    if gap:
        return gap, None
    lines = []
    for line in tree.source("snmpd").lines:
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if words[0].lower() in ("includefile", "includedir"):
            return "unproven: snmpd include", None
        lines.append(words)
    return "", lines


@_register("v1v2c_community")
def v1v2c_community(tree, context):
    gap, lines = _snmpd(tree)
    if gap:
        return Result(gap)
    count = sum(1 for words in lines if words[0].lower() in (
        "rocommunity", "rwcommunity", "rocommunity6", "rwcommunity6", "com2sec", "com2sec6", "com2secunix"))
    return Result(hits=(_hit(tree, "snmpd", "community", count=count),) if count else ())


@_register("rw_access")
def rw_access(tree, context):
    gap, lines = _snmpd(tree)
    if gap:
        return Result(gap)
    count = 0
    for words in lines:
        directive = words[0].lower()
        if directive in ("rwcommunity", "rwcommunity6", "rwuser"):
            count += 1
        elif directive == "access" and len(words) >= 8 and words[7].lower() != "none":
            count += 1
    return Result(hits=(_hit(tree, "snmpd", "write-access", count=count),) if count else ())


# --- services -------------------------------------------------------------------------------------

def _listeners(tree):
    rows = []
    for line in tree.source("listeners").lines:
        words = line.split()
        if len(words) < 6 or words[0] not in ("tcp", "udp"):
            return None
        local = words[4]
        host, _, port = local.rpartition(":")
        if not port.isdigit():
            if port == "*":
                continue
            return None
        loopback = host.startswith("127.") or host.startswith("[::1]") or "%lo" in host
        names = re.findall(r'\("([^"]+)"', " ".join(words[6:]))
        rows.append((words[0], int(port), loopback, tuple(names)))
    return rows


@_register("unexpected_listener", applies=_intent("allowed_listeners"))
def unexpected_listener(tree, context):
    gap = _gap(tree, "listeners")
    if gap:
        return Result(gap)
    rows = _listeners(tree)
    if rows is None:
        return Result("unproven: listener format")
    allowed = set(context.intent["allowed_listeners"])
    found = {}
    for protocol, port, loopback, names in rows:
        key = "%s/%d" % (protocol, port)
        if loopback or key in allowed or names and all("%s:%s" % (key, name) in allowed for name in names):
            continue
        found.setdefault(key, set()).update(names)
    return Result(hits=tuple(_hit(tree, "listeners", key, process=",".join(sorted(names)) or "unknown")
                             for key, names in sorted(found.items())))


@_register("cleartext")
def cleartext(tree, context):
    gap = _gap(tree, "listeners")
    if gap:
        return Result(gap)
    rows = _listeners(tree)
    if rows is None:
        return Result("unproven: listener format")
    found = {}
    for protocol, port, loopback, names in rows:
        if loopback:
            continue
        daemon = next((name for name in names if name in CLEARTEXT_PROCESSES), None)
        if daemon is None and names and not CLEARTEXT_LAUNCHERS & set(names):
            continue
        service = CLEARTEXT_PORTS.get((protocol, port)) or daemon
        if service:
            found["%s/%d" % (protocol, port)] = service
    return Result(hits=tuple(_hit(tree, "listeners", key, service=service) for key, service in sorted(found.items())))


# --- kernel network parameters --------------------------------------------------------------------

def _sysctl(tree):
    values = {}
    for line in tree.source("sysctl").lines:
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    return values


@_register("ip_forward")
def ip_forward(tree, context):
    gap = _gap(tree, "sysctl")
    if gap:
        return Result(gap)
    values = _sysctl(tree)
    if "net.ipv4.ip_forward" not in values:
        return Result("unproven: net.ipv4.ip_forward")
    if HOST_ROLES & set(context.intent.get("host_roles", ())):
        return Result()
    return Result(hits=tuple(_hit(tree, "sysctl", key, value=1) for key in
                             ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding") if values.get(key) == "1"))


REDIRECT_KEYS = ("net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.default.accept_redirects",
                 "net.ipv6.conf.all.accept_redirects", "net.ipv6.conf.default.accept_redirects",
                 "net.ipv4.conf.all.send_redirects", "net.ipv4.conf.default.send_redirects",
                 "net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.default.accept_source_route",
                 "net.ipv6.conf.all.accept_source_route", "net.ipv6.conf.default.accept_source_route")


@_register("redirects")
def redirects(tree, context):
    gap = _gap(tree, "sysctl")
    if gap:
        return Result(gap)
    values = _sysctl(tree)
    if any(key not in values for key in REDIRECT_KEYS if key.startswith("net.ipv4.")):
        return Result("unproven: IPv4 redirect parameters")
    # A missing IPv6 key means IPv6 is disabled in the kernel; sysctl -e skips it.
    return Result(hits=tuple(_hit(tree, "sysctl", key, value=1) for key in REDIRECT_KEYS
                             if values.get(key, "0") not in ("0", "-1")))


@_register("rp_filter")
def rp_filter(tree, context):
    """The kernel checks an interface with the higher of `all` and the interface's own value;
    `default` is only the value a new interface starts with."""
    gap = _gap(tree, "sysctl")
    if gap:
        return Result(gap)
    common = _sysctl(tree).get("net.ipv4.conf.all.rp_filter")
    if common not in ("0", "1", "2"):
        return Result("unproven: rp_filter parameters")
    if common != "0":
        return Result()
    gap = _gap(tree, "rp-filter")
    if gap:
        return Result(gap)
    hits = []
    for key, value in sorted(_keyed(tree, "rp-filter").items()):
        match = re.fullmatch(r"net\.ipv4\.conf\.(.+)\.rp_filter", key)
        if match is None or value not in ("0", "1", "2"):
            return Result("unproven: rp_filter parameters")
        if match[1] not in ("all", "default", "lo") and value == "0":
            hits.append(_hit(tree, "rp-filter", match[1], value=0))
    return Result(hits=tuple(hits))


# --- updates (Debian family and Fedora) -----------------------------------------------------------

def _debian(tree):
    return "" if tree.identity.family == FAMILY_DEBIAN else "unproven: distribution family"


def _fedora(tree):
    return tree.identity.distribution == "fedora"


def _package_list_gap(tree, source):
    lists = [_number(line.strip()) for line in tree.source(source).lines]
    now = _number(next(iter(tree.source("clock").lines), "").strip())
    if not lists or None in lists or now is None or (source == "apt-lists" and len(lists) != 1):
        return "unproven: package list age"
    # DNF may retain older caches. The newest timestamp also exposes any future date.
    age = now - max(lists)
    if age < 0:
        return "unproven: package list age"
    if age > APT_LIST_MAX_AGE_SECONDS:
        return "unproven: package lists older than 7 days"
    return ""


def _dnf_security(tree):
    gap = _gap(tree, "dnf-security", "dnf-lists", "clock") or _package_list_gap(tree, "dnf-lists")
    if gap:
        return Result(gap)
    try:
        rows = json.loads(tree.source("dnf-security").text)
    except (ValueError, RecursionError):
        rows = None
    # One row per advisory and package; without --updates dnf5 lists only the updates that are available.
    if not isinstance(rows, list) or not all(
            isinstance(row, dict) and all(isinstance(row.get(key), str) and row[key].strip()
                                          for key in ("name", "type", "severity", "nevra"))
            and row["type"] == "security" for row in rows):
        return Result("unproven: dnf-security format")
    count = len({row["nevra"] for row in rows})
    return Result(hits=(_hit(tree, "dnf-security", "security", count=count),) if count else ())


def _update_timer_state(tree, names):
    """Return None for an absent unit and 'unknown' for inconclusive timer data."""
    states = {}
    saw_timer = False
    for line in tree.source("unit-files").lines:
        name, *columns = line.split()
        if not name.endswith(".timer"):
            continue
        saw_timer = True
        if name not in names:
            continue
        if not columns or (name in states and states[name] != columns[0]):
            return "unknown"
        states[name] = columns[0]
    if not states:
        return None if saw_timer else "unknown"
    # An alias has no state of its own. The remaining rows must agree.
    actual = set(states.values()) - {"alias"}
    if len(actual) != 1:
        return "unknown"
    state = actual.pop()
    return state if state in ("enabled", "disabled", "masked", "masked-runtime") else "unknown"


def _dnf_automatic(tree):
    config = tree.source("dnf-automatic")
    gap = section_missing("dnf-automatic") if config is None else _gap(tree, "unit-files")
    if gap:
        return Result(gap)
    state = _update_timer_state(tree, DNF_TIMERS)
    if state == "unknown":
        return Result("unproven: unit-files timers")
    if state is None:
        return Result(hits=(_hit(tree, "unit-files", "dnf-automatic", state="not-installed"),))
    lines = [line.strip() for line in config.lines]
    if config.state != CONTENT or not lines or not re.fullmatch(r"read=[1-9][0-9]*", lines[-1]):
        return Result("unproven: dnf-automatic")
    if state != "enabled":
        return Result(hits=(_hit(tree, "unit-files", "timer", state="timer-" + state),))
    values = [line.partition("=")[2].strip().lower() for line in lines[:-1]]
    if not values or values[-1] in DNF_OFF:
        return Result(hits=(_hit(tree, "dnf-automatic", "apply_updates", state="disabled"),))
    return Result() if values[-1] in DNF_ON else Result("unproven: dnf-automatic format")


def _dnf_reboot(tree):
    gap = _gap(tree, "dnf-reboot")
    if gap:
        return Result(gap)
    *text, rc = [line.strip() for line in tree.source("dnf-reboot").lines] or [""]
    if rc == "rc=0" and DNF_NO_REBOOT in text:
        return Result()
    if rc == "rc=1" and DNF_REBOOT in text:
        return Result(hits=(_hit(tree, "dnf-reboot", "reboot", state="pending"),))
    return Result("unproven: dnf needs-restarting")


@_register("security_updates")
def security_updates(tree, context):
    if _fedora(tree):
        return _dnf_security(tree)
    gap = (_debian(tree) or _gap(tree, "apt-upgradable", "apt-lists", "clock")
           or _package_list_gap(tree, "apt-lists"))
    if gap:
        return Result(gap)
    count = 0
    for line in tree.source("apt-upgradable").lines:
        if line.strip() in APT_LISTING:
            continue
        match = APT_UPGRADABLE.fullmatch(line.strip())
        if match is None:
            # Translated or unknown output: a pending update cannot be told from another line.
            return Result("unproven: apt-upgradable format")
        if any(suite.endswith("-security") for suite in match[1].split(",")):
            count += 1
    return Result(hits=(_hit(tree, "apt-upgradable", "security", count=count),) if count else ())


@_register("no_auto_updates")
def no_auto_updates(tree, context):
    if _fedora(tree):
        return _dnf_automatic(tree)
    gap = _debian(tree) or _gap(tree, "apt-config", "unit-files")
    if gap:
        return Result(gap)
    periodic = {}
    for line in tree.source("apt-config").lines:
        match = re.fullmatch(r'APT::Periodic::(Unattended-Upgrade|Enable) "([^"]*)";', line.strip())
        if match:
            periodic[match[1]] = match[2]
    service = {tuple(fields[1:2]) for fields in (line.split() for line in tree.source("unit-files").lines)
               if fields[0] == "unattended-upgrades.service"}
    if () in service or len(service) > 1:
        return Result("unproven: unattended-upgrades.service")
    if not service or service.pop()[0] in ("masked", "masked-runtime"):
        return Result(hits=(_hit(tree, "apt-config", "unattended-upgrade", state="not-installed"),))
    # APT::Periodic::Enable "0" stops apt.systemd.daily, and with it every periodic APT task.
    if periodic.get("Enable") == "0":
        return Result(hits=(_hit(tree, "apt-config", "periodic", state="disabled"),))
    if periodic.get("Unattended-Upgrade") in (None, "", "0"):
        return Result(hits=(_hit(tree, "apt-config", "unattended-upgrade", state="disabled"),))
    state = _update_timer_state(tree, (APT_UPGRADE_TIMER,))
    if state == "unknown":
        return Result("unproven: unit-files timers")
    if state is None:
        return Result(hits=(_hit(tree, "unit-files", "timer", state="not-installed"),))
    if state != "enabled":
        return Result(hits=(_hit(tree, "unit-files", "timer", state="timer-" + state),))
    return Result()


@_register("reboot_required")
def reboot_required(tree, context):
    if _fedora(tree):
        return _dnf_reboot(tree)
    gap = _debian(tree)
    if gap:
        return Result(gap)
    item = tree.source("reboot-required")
    if item is None:
        return Result(section_missing("reboot-required"))
    if item.state == CONTENT:
        return Result(hits=(_hit(tree, "reboot-required", "reboot", state="pending"),))
    if item.state == "file-missing":
        return Result()
    return Result(_gap(tree, "reboot-required"))
