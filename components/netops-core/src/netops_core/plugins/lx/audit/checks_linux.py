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
from dataclasses import dataclass

from netops_core.rules import EVALUATED, NOT_EVALUATED, Check, section_missing

from .l1_linux import CONTENT, FAMILY_DEBIAN, sshd_settings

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


def _time_sources(tree):
    """(daemon, configured sources) or a gap."""
    gap = _gap(tree, "running")
    if gap:
        return gap, None
    running = _running(tree)
    if running & {"chrony.service", "chronyd.service"}:
        gap = _gap(tree, "chrony")
        if gap:
            return gap, None
        lines = tree.source("chrony").lines
        # chronyc prints the header also without a source; an answer without it is not an empty list
        if not any(line.startswith("MS Name/IP address") for line in lines):
            return "unproven: chronyc sources", None
        sources = []
        for line in lines:
            match = re.match(r"([\^=#])([*+\-?x~ ])\s+(\S+)", line)
            if match and match[1] in "^=":
                sources.append(match[3])
        return "", ("chrony", sources)
    if "systemd-timesyncd.service" in running:
        gap = _gap(tree, "timesync")
        if gap:
            return gap, None
        values = _keyed(tree, "timesync")
        if not {"SystemNTPServers", "FallbackNTPServers"} <= values.keys():
            return "unproven: timesyncd servers", None
        servers = values["SystemNTPServers"].split() + values.get("LinkNTPServers", "").split()
        return "", ("timesyncd", servers or values["FallbackNTPServers"].split())
    if running & NTP_OTHER:
        return "unproven: NTP daemon", None
    return "", ("", [])


@_register("no_ntp_source")
def no_ntp_source(tree, context):
    gap, found = _time_sources(tree)
    if gap:
        return Result(gap)
    daemon, sources = found
    if not daemon:
        return Result(hits=(_hit(tree, "running", "time-service", state="no-time-service"),))
    if not sources:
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


@_register("unexpected_server", applies=_intent("ntp_servers"))
def unexpected_server(tree, context):
    gap, found = _time_sources(tree)
    if gap:
        return Result(gap)
    daemon, sources = found
    expected = context.intent["ntp_servers"]
    if daemon == "chrony":
        # chronyc -n prints addresses; a name in the intent cannot be compared offline.
        if any(_address(item) is None for item in expected):
            return Result("unproven: ntp_servers names on a chrony host")
        allowed = {_address(item) for item in expected}
        unexpected = sorted({item for item in sources if _address(item) not in allowed})
    else:
        # timesyncd prints the configured text: names as names, addresses compared as addresses.
        allowed = {item.lower() for item in expected} | {_address(item) for item in expected} - {None}
        unexpected = sorted({item for item in sources if item.lower() not in allowed
                             and (_address(item) is None or _address(item) not in allowed)})
    source = "chrony" if daemon == "chrony" else "timesync"
    return Result(hits=tuple(_hit(tree, source, item, state="unexpected-server") for item in unexpected))


# --- logging --------------------------------------------------------------------------------------

REMOTE_ACTION = re.compile(r'(?:^|[\s;])@@?\(?[^\s@]|type\s*=\s*"om(?:fwd|relp)"|:om(?:fwd|relp):', re.I)
INCLUDE = re.compile(r'(?i)^\$IncludeConfig\s+(\S+)|include\s*\(\s*file\s*=\s*"([^"]+)"')
RSYSLOG_MAIN = "/etc/rsyslog.conf"
RSYSLOG_FILE = re.compile(r"(/etc/rsyslog\.conf|/etc/rsyslog\.d/[^:]+):(.*)")


def _glob(pattern, path):
    """glob(3) as rsyslog uses it: one directory level, a leading dot only when the pattern has it."""
    folder, _, name = path.rpartition("/")
    pattern_folder, _, pattern_name = pattern.rpartition("/")
    if folder != pattern_folder:
        return False
    if not pattern_name:
        return True  # an include of a directory loads its files
    if name.startswith(".") and not pattern_name.startswith("."):
        return False
    return fnmatch.fnmatchcase(name, pattern_name)


def _rsyslog(tree):
    """(loaded lines) or a gap. Lines of files that no include loads (50-remote.conf.disabled) do not count."""
    files, unnamed = {}, []
    for line in tree.source("rsyslog").lines:
        match = RSYSLOG_FILE.fullmatch(line)
        if match:
            files.setdefault(match[1], []).append(match[2])
        else:
            unnamed.append(line)
    if unnamed:
        # Without file names a line is loaded or not; only the absence of any remote action is certain.
        if any(REMOTE_ACTION.search(line) for line in unnamed) or files:
            return "unproven: rsyslog file names", None
        return "", unnamed
    loaded, pending, lines = set(), [RSYSLOG_MAIN], []
    while pending:
        path = pending.pop(0)
        if path in loaded:
            continue
        loaded.add(path)
        for line in files.get(path, ()):
            lines.append(line)
            include = INCLUDE.search(line.strip())
            if include is None:
                continue
            pattern = include[1] or include[2]
            if not pattern.startswith(("/etc/rsyslog.d/", RSYSLOG_MAIN)):
                return "unproven: rsyslog include outside /etc/rsyslog.d", None
            pending.extend(sorted(name for name in files if _glob(pattern, name)))
    return "", lines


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
        gap, lines = _rsyslog(tree)
        if gap:
            return Result(gap)
        if any(REMOTE_ACTION.search(line) for line in lines):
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


# --- updates (Debian family) ----------------------------------------------------------------------

def _debian(tree):
    return "" if tree.identity.family == FAMILY_DEBIAN else "unproven: distribution family"


def _fedora(tree):
    return tree.identity.distribution == "fedora"


def _dnf_security(tree):
    gap = _gap(tree, "dnf-security", "dnf-lists", "clock")
    if gap:
        return Result(gap)
    lists = [_number(line.strip()) for line in tree.source("dnf-lists").lines]
    now = _number(next(iter(tree.source("clock").lines), "").strip())
    if not lists or None in lists or now is None:
        return Result("unproven: package list age")
    if now - max(lists) > APT_LIST_MAX_AGE_SECONDS:
        return Result("unproven: package lists older than 7 days")
    try:
        rows = json.loads(tree.source("dnf-security").text)
    except (ValueError, RecursionError):
        rows = None
    # One row per advisory and package; without --updates dnf5 lists only the updates that are available.
    if not isinstance(rows, list) or not all(
            isinstance(row, dict) and all(isinstance(row.get(key), str) and row[key]
                                          for key in ("name", "type", "severity", "nevra"))
            and row["type"] == "security" for row in rows):
        return Result("unproven: dnf-security format")
    count = len({row["nevra"] for row in rows})
    return Result(hits=(_hit(tree, "dnf-security", "security", count=count),) if count else ())


def _dnf_automatic(tree):
    config = tree.source("dnf-automatic")
    gap = section_missing("dnf-automatic") if config is None else _gap(tree, "unit-files")
    if gap:
        return Result(gap)
    timers = [line.split() for line in tree.source("unit-files").lines if line.split()[0].endswith(".timer")]
    if not timers:
        return Result("unproven: unit-files timers")
    states = [state for name, state in (words[:2] for words in timers if len(words) > 1) if name in DNF_TIMERS]
    if not states:
        return Result(hits=(_hit(tree, "unit-files", "dnf-automatic", state="not-installed"),))
    lines = [line.strip() for line in config.lines]
    if config.state != CONTENT or not lines or not re.fullmatch(r"read=[1-9][0-9]*", lines[-1]):
        return Result("unproven: dnf-automatic")
    if "enabled" not in states:
        # One timer is an alias of the other, which carries the state.
        state = next((state for state in states if state != "alias"), "alias")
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
    gap = _debian(tree) or _gap(tree, "apt-upgradable", "apt-lists", "clock")
    if gap:
        return Result(gap)
    lists = _number(next(iter(tree.source("apt-lists").lines), "").strip())
    now = _number(next(iter(tree.source("clock").lines), "").strip())
    if lists is None or now is None:
        return Result("unproven: package list age")
    if now - lists > APT_LIST_MAX_AGE_SECONDS:
        return Result("unproven: package lists older than 7 days")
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
    installed = any(line.split()[:1] == ["unattended-upgrades.service"] and "masked" not in line.split()[1:2]
                    for line in tree.source("unit-files").lines)
    if not installed:
        return Result(hits=(_hit(tree, "apt-config", "unattended-upgrade", state="not-installed"),))
    # APT::Periodic::Enable "0" stops apt.systemd.daily, and with it every periodic APT task.
    if periodic.get("Enable") == "0":
        return Result(hits=(_hit(tree, "apt-config", "periodic", state="disabled"),))
    if periodic.get("Unattended-Upgrade") in (None, "", "0"):
        return Result(hits=(_hit(tree, "apt-config", "unattended-upgrade", state="disabled"),))
    # The timer is listed when unit-files includes timers; a snapshot without the line proves nothing.
    timer = next((line.split() for line in tree.source("unit-files").lines
                  if line.split()[:1] == [APT_UPGRADE_TIMER]), None)
    if timer is not None and timer[1:2] in (["disabled"], ["masked"]):
        return Result(hits=(_hit(tree, "unit-files", "timer", state="timer-" + timer[1]),))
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
