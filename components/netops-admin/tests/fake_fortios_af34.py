"""A FortiOS simulator for tables using vault-backed secrets (vpn ipsec phase1-interface, wireless-controller vap,
user local, system snmp user) and the firewall user group.

Built on fake_fortios_tables (FortiGate-60F 7.6.8 build3744: show omits defaults, edit is an upsert, a delete of an
object another one names is refused with -23, a line the device refuses ends the block) and on the captured answers:

- the Phase 2 selector a gateway may carry is the captured ``show vpn ipsec phase2-interface`` layout of the lab
  (fixtures/fortios_7_6_8_firewall_cleanup/phase2-source.txt) with the name of the gateway put in;
- a secret written by ``set <attribute> "<value>"`` is kept as ``ENC <ciphertext>``: FortiOS draws a new ciphertext on
  every set (random IV), so a replacement with the same value shows another one; ``store_plain`` keeps the plain form
  instead (a device that would not encrypt, secret_readback_unverified);
- a gateway and a VAP bring the interface of the same name (type tunnel with the gateway interface, type vap-switch),
  printed in ``config system interface`` and answered to ``show system interface "<name>"``; it goes with the object.

The layouts of the FortiOS vault-backed tables themselves are not measured yet;
the defaults follow the profiles.
"""
from __future__ import annotations

import base64
from pathlib import Path

from fake_fortios import quoted
from fake_fortios_tables import FakeFortiOSTables, FakeFortiOSTablesWebhook, Table

from netops_core.plugins.ft.identity import fortios as l1_fortios

PHASE1, VAP, LOCAL, GROUP, SNMP = ("vpn ipsec phase1-interface", "wireless-controller vap", "user local", "user group",
                                   "system snmp user")
PHASE2 = "vpn ipsec phase2-interface"
SYSINFO = "system snmp sysinfo"
SECRETS = {PHASE1: ("psksecret",), VAP: ("passphrase", "sae-password"), LOCAL: ("passwd",),
           SNMP: ("auth-pwd", "priv-pwd")}
DERIVED = {PHASE1: "tunnel", VAP: "vap-switch"}
PHASE2_SOURCE = Path(__file__).parent / "fixtures" / "fortios_7_6_8_firewall_cleanup" / "phase2-source.txt"


def af34_tables():
    return {
        PHASE1: Table(defaults={"peertype": "any", "net-device": "disable", "authmethod": "psk", "ike-version": "1"},
                      quoted_names=("interface", "comments"),
                      order=("interface", "ike-version", "peertype", "net-device", "remote-gw", "authmethod",
                             "proposal", "dhgrp", "comments", "psksecret")),
        VAP: Table(defaults={"pmf": "disable", "schedule": "always"}, quoted_names=("ssid", "schedule"),
                   order=("ssid", "security", "passphrase", "sae-password", "pmf", "schedule")),
        LOCAL: Table(defaults={"status": "enable"}, order=("type", "passwd", "status")),
        GROUP: Table(defaults={"group-type": "firewall"}, quoted_names=("member",), order=("member", "group-type")),
        SNMP: Table(defaults={"status": "enable", "security-level": "no-auth-no-priv", "auth-proto": "sha",
                              "priv-proto": "aes"},
                    order=("status", "notify-hosts", "security-level", "auth-proto", "auth-pwd", "priv-proto",
                           "priv-pwd")),
        # The agent; the whole show prints an empty section while every attribute is at its default
        # (fixtures/fortios_7_6_8_e15/PROVENANCE.md)
        SYSINFO: Table(kind="singleton", defaults={"status": "disable"},
                       quoted_names=("description", "contact-info", "location"),
                       order=("status", "description", "contact-info", "location")),
        PHASE2: Table(quoted_names=("phase1name",),
                      order=("phase1name", "proposal", "dhgrp", "auto-negotiate", "src-subnet", "dst-subnet")),
    }


class AF34Mixin:
    def _af34_init(self):
        self.store_plain = False
        self.plain = {}            # (table, key, attribute) -> the value the device was given (test evidence only)
        self.ciphers = 0
        self.derived = {}          # name -> {"type": ..., "interface": ...}
        self.zones = {}            # system zone name -> interface names
        self.interfaces = ["port1", "port2", "wan1", "internal"]
        self.admin_group = None    # a user group the administrator account of the snapshot uses (remote-group)

    def _cipher(self, value):
        # a ciphertext that never holds the value: a counter and a fixed salt, base64 as FortiOS prints it
        self.ciphers += 1
        number = self.ciphers
        return "ENC " + base64.b64encode(b"af34-iv-%06d-%02d" % (number, len(value) % 97)).decode("ascii")

    def reencrypt(self, table, key, attribute):
        """A change outside NetOps that writes the same value again (another ciphertext)."""
        item = self.tables[table].objects[key]["attrs"]
        item[attribute] = self._cipher(self.plain.get((table, key, attribute), "x"))

    def add_phase2(self, name, phase1):
        """The captured Phase 2 selector of the lab, bound to the gateway phase1."""
        section = l1_fortios.parse(PHASE2_SOURCE.read_text()).sub[PHASE2]
        node = next(iter(section.entries.values()))
        attrs = {attr: item.value() for attr, item in node.attrs.items()}
        attrs["phase1name"] = phase1
        self.tables[PHASE2].objects[name] = {"attrs": attrs, "children": {}}

    def _settle(self):
        for table, names in SECRETS.items():
            for key, item in self.tables[table].objects.items():
                for name in names:
                    value = item["attrs"].get(name)
                    if value is None or value.startswith("ENC "):
                        continue
                    self.plain[(table, key, name)] = value
                    if not self.store_plain:
                        item["attrs"][name] = self._cipher(value)
        for table, kind in DERIVED.items():
            for key, item in self.tables[table].objects.items():
                row = self.derived.setdefault(key, {"type": kind})
                if table == PHASE1 and item["attrs"].get("interface"):
                    row["interface"] = item["attrs"]["interface"]
        for name in list(self.derived):
            if not any(name in self.tables[table].objects for table in DERIVED):
                del self.derived[name]

    def _derived_lines(self, name):
        row = self.derived[name]
        lines = ['    edit "%s"' % name, '        set vdom "root"', "        set type %s" % row["type"]]
        if "interface" in row:
            lines.append("        set interface %s" % quoted(row["interface"]))
        return lines + ["    next"]

    def _with_derived(self, text):
        if self.admin_group is not None:
            text = text.replace("        set ip6-trusthost1 2001:db8::/32\n", "        set ip6-trusthost1 2001:db8::/32\n"
                                '        set remote-auth enable\n        set remote-group "%s"\n' % self.admin_group, 1)
        head, marker, tail = text.partition("config system interface\n")
        body, end, rest = tail.partition("end\n")
        extra = "".join("\n".join(self._derived_lines(name)) + "\n" for name in self.derived)
        zones = "".join('    edit "%s"\n        set interface %s\n    next\n'
                        % (name, " ".join(quoted(item) for item in members)) for name, members in self.zones.items())
        zone_block = ("config system zone\n" + zones + "end\n") if self.zones else ""
        return head + marker + body + extra + end + zone_block + rest

    def _af34_check(self, command):
        if command.startswith('show system interface "'):
            name = command.split('"')[1]
            if name not in self.derived:
                return "entry is not found in table\n"
            return "\n".join(["config system interface", *self._derived_lines(name), "end", ""])
        return None


class FakeFortiOSAF34(AF34Mixin, FakeFortiOSTables):
    """FortiGate-60F, FortiOS 7.6.8 build3744 (cli-script safeguard) with the tables using vault-backed secrets."""

    def __init__(self):
        super().__init__(af34_tables())
        self._af34_init()

    def snapshot(self):
        return self._with_derived(super().snapshot())

    def _run(self, lines, automatic=False):
        try:
            return super()._run(lines, automatic)
        finally:
            self._settle()

    def check_query(self, command):
        shown = self._af34_check(command)
        return super().check_query(command) if shown is None else shown

    def query(self, command):
        # The write account reads the target and its interface in the held session right before the write
        shown = self._af34_check(command) or self.tables_show(command)
        if shown is None:
            return super().query(command)
        self._connect()
        self._fire()
        return shown


class FakeFortiOSAF34Webhook(AF34Mixin, FakeFortiOSTablesWebhook):
    """The FortiGate 80F HA pair, FortiOS 8.0.2 build0251 (webhook safeguard) with the tables using vault-backed secrets."""

    def __init__(self):
        super().__init__(af34_tables())
        self._af34_init()

    def snapshot(self):
        return self._with_derived(super().snapshot())

    def _run(self, lines, automatic=False):
        try:
            return super()._run(lines, automatic)
        finally:
            self._settle()
