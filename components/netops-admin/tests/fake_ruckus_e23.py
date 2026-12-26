"""The simulated Unleashed controller of fake_ruckus extended by an interpreter of the Unleashed 200.15 CLI
lines the E23 modules type: the WLAN tuning lines of config-wlan, config-sys with config-sys-snmpv2, config-aaa, the
debug restore, and the reads show aaa all and show ap all.

The answers are the ones the vendor reference prints (tests/fixtures/ruckus_e23/vendor_cli_reference.txt, checked by
test_ruckus_e23.test_fake_answers_are_documented_ones); the listings are measured ones (show config, show wlan all,
show sysinfo of the measured fixtures and show ap all of the wireless inventory capture). The answers and the listing
lines of every WLAN tuning line are measured (cli_bss_minrate.out, show_wlan_bss_minrate.out); a line in a state that was not measured is refused (NOT_MEASURED). Two answers have no example in the
reference and are modelled by analogy with the measured WLAN and DHCP relay entries: loading an existing AAA entry
("has been loaded") and leaving config-sys (no answer line).
"""
from __future__ import annotations

import copy
import re
from pathlib import Path

from fake_ruckus import OK, UNRECOGNIZED, FakeRuckus, _block_values

from netops_admin.access import AccessError

HELPER = Path(__file__).resolve().parents[2] / "netops-helper" / "tests" / "fixtures"
AP_ALL = HELPER / "ruckus_wireless_inventory" / "show_ap_all.out"
SNMP_UPDATED = "The SNMP v2 agent settings have been updated."
AAA_LOADED = "The AAA server '%s' has been loaded. To save the AAA server, type 'end' or 'exit'."
AAA_CREATED = "The AAA server '%s' has been created. To save the AAA server, type 'end' or 'exit'."
AAA_SAVED = "The AAA server '%s' has been updated and saved."
RESTORE_PROGRESS = (" ** Checking if memory is sufficient**", " ** Downloading backup file **",
                    " ** Verifying the backup file **")
RESTORE_FAILED = "Invalid backup file"
# measured (fixtures/ruckus_e23/cli_bss_minrate.out, show_wlan_bss_minrate.out): the AP announces the management frame rate
# before it confirms the line, and changes that rate with the BSS minimum rate
MINRATE_FOLLOWS = "The mgmt-tx-rate will be set to the same value as bss-minrate."
MINRATE_RESET = "The mgmt-tx-rate will be set to 2Mbps due to bss-minrate change."
MINRATE_LISTED = {None: ("Disabled", "2.0Mbps", "6.0Mbps"), "2": ("2.0 Mbps", "2.0Mbps", "6.0Mbps"),
                  "5.5": ("5.5 Mbps", "5.5Mbps", "6.0Mbps"), "12": ("12.0 Mbps", "12.0Mbps", "12.0Mbps")}
# measured (the same files): ofdm-only decides which rates the AP accepts and sets
MINRATE_LISTED_OFDM = {None: ("Disabled", "6.0Mbps", "6.0Mbps"), "12": ("12.0 Mbps", "12.0Mbps", "12.0Mbps")}
MINRATE_RESET_OFDM = "The mgmt-tx-rate will be set to 6Mbps due to bss-minrate change."
MINRATE_REFUSED_OFDM = "The minimum transmission rate of the WLAN in the BSS should be like 12, 24 (Mbps)."
OFDM_ENABLED = "The mgmt-tx-rate will be set to 6Mbps due to ofdm-only enable."
OFDM_DISABLED = "The mgmt-tx-rate will be set to 2Mbps due to ofdm-only disable."
OFDM_DISABLED_FOLLOWS = "The mgmt-tx-rate will be set to the same value as bss-minrate due to ofdm-only change."
THRESHOLD_REFUSED = "The Directed MC/BC threshold must be a number between 1 and 10. 1 means disable MC/BC function"
BAND_REFUSED = ("Must enable the Band-Balancing under config-band-balancing mode before setting Band-Balancing under"
                " config-wlan mode.")
NOT_MEASURED = "The simulated AP does not know the answer to this line: it was not measured in this state."
MINRATE_FIELDS = ("BSS Minrate", "Tx. Rate of Management Frame(2.4GHz)", "Tx. Rate of Management Frame(5GHz)")


class FakeRuckusE23(FakeRuckus):
    secret_tag_key = None  # like DeviceAccess: execute.Runtime sets the HMAC key of the state directory
    PROMPTS = {**FakeRuckus.PROMPTS, "sys": "(config-sys)", "snmpv2": "(config-sys-snmpv2)", "aaa": "(config-aaa)",
               "debug": "(debug)"}

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("selected", ("netops-wireless-wlans-test", "agent", "radius-auth"))
        super().__init__(*args, **kwargs)
        self.agent = {"Status": "Disabled", "Contact": "", "Location": "", "RO Community": "FAKE-SECRET-03",
                      "RW Community": "FAKE-SECRET-04"}
        self.admin_mode = "Authenticate using the host02 name and password"
        self.aaa_servers = {"radius-auth": {"type": "RADIUS server", "ip": "192.0.2.99", "port": "1812",
                                            "secret": "FAKE-SECRET-32"},
                            "radius-accounting": {"type": "RADIUS Accounting server", "ip": "192.0.2.7",
                                                  "port": "1813", "secret": "FAKE-SECRET-31"}}
        self.login_fails = False        # the write account cannot log in any more (a change cut its access)
        self.lock_on_aaa_write = False  # an AAA write makes login_fails true
        self.store_community = None     # the device stores this instead of the typed read-only community
        self.tftp = {}                  # served backup file name -> function(fake) applied by a restore
        self.restart_polls = 0          # reads that fail after a restore before the controller answers again
        self.missing_aps_polls = 0      # reads after the restart that still list no AP
        self.restored = []
        self.keep_management_rate = False  # bss-minrate leaves the management frame rate as it is (not measured)
        self.uptime = None              # the Uptime show sysinfo lists (None: the measured one)
        self.restart_on_restore = True  # a restore restarts the controller (its uptime starts again)

    # --- reads --------------------------------------------------------------------------------------------------
    def _config(self, text: str) -> str:
        agent = "".join("  %s= %s\n" % (name, value) if value else "  %s=\n" % name for name, value in self.agent.items())
        text = re.sub(r"(?ms)^SNMP Agent:\n.*?\n\n", lambda _m: "SNMP Agent:\n" + agent + "\n", text, count=1)
        return re.sub(r"(?m)^    Mode= .*$", "    Mode= " + self.admin_mode, text, count=1)

    def _aaa(self) -> str:
        lines = ["AAA:", "  ID:", "    1:", "      Name= Local Database", "      Type= Local",
                 "    2:", "      Name= Guest Accounts", "      Type= Guest"]
        for number, (name, server) in enumerate(self.aaa_servers.items(), 3):
            accounting = server["type"] == "RADIUS Accounting server"
            lines += ["    %d:" % number, "      Name= " + name, "      Type= " + server["type"]]
            if not accounting:
                lines.append("      Auth Method=")
            lines += ["      Primary RADIUS%s:" % (" Accounting" if accounting else ""),
                      "        IP Address= " + server["ip"], "        Port= " + server["port"],
                      "        %s= %s" % ("Secret" if accounting else "Shared Secret", server["secret"]),
                      "      Secondary RADIUS%s:" % (" Accounting" if accounting else ""), "        Status= Disabled"]
        return "\n".join(lines)

    def _gate(self):
        if self.restart_polls > 0:
            self.restart_polls -= 1
            raise RuntimeError("the controller restarts")

    def _answer(self, command: str, *, reveal_passphrases=False) -> str:
        if command == "show sysinfo" and self.uptime is not None:
            text = super()._answer(command, reveal_passphrases=reveal_passphrases)
            return re.sub(r"(?m)^  Uptime= .*$", "  Uptime= " + self.uptime, text, count=1)
        if command == "show config":
            text = super()._answer(command, reveal_passphrases=reveal_passphrases)
            return self._config(text)
        if command == "show aaa all":
            return self._aaa() + "\n \nruckus# "
        if command == "show ap all":
            if self.missing_aps_polls > 0:
                self.missing_aps_polls -= 1
                return "AP:\n \nruckus# "
            return AP_ALL.read_text(encoding="utf-8").split("\n", 1)[1].rstrip("\n") + "\n \nruckus# "
        return super()._answer(command, reveal_passphrases=reveal_passphrases)

    def query(self, command):
        if self.login_fails:
            raise AccessError("the device refused the login")
        self._gate()
        return super().query(command)

    def check_query(self, command):
        self._gate()
        return super().check_query(command)

    # --- writes -------------------------------------------------------------------------------------------------
    def apply(self, steps, spec):
        if self.login_fails:
            raise AccessError("the device refused the login", 0)
        return super().apply(steps, spec)

    def _line(self, text, mode, pending, name):
        for prefix, answer in self.refuse.items():
            if text.startswith(prefix):
                return answer, mode, pending, name
        words = text.split()
        if mode == "enable" and words == ["debug"]:
            return "You have all rights in this mode.", "debug", None, None
        if mode == "debug":
            return self._debug_line(words, mode, pending, name)
        if mode == "config" and words == ["system"]:
            return "", "sys", None, None
        if mode == "config" and len(words) == 2 and words[0] == "aaa":
            if words[1] not in self.aaa_servers:
                return AAA_CREATED % words[1], "aaa", {"type": None, "ip": "", "port": "", "secret": ""}, words[1]
            return AAA_LOADED % words[1], "aaa", dict(self.aaa_servers[words[1]]), words[1]
        if mode == "sys":
            if words == ["snmpv2"]:
                return "", "snmpv2", dict(self.agent), None
            if words == ["no", "snmpv2"]:
                self.agent["Status"] = "Disabled"
                return SNMP_UPDATED, mode, pending, name
            if words in (["exit"], ["end"]):
                return "", "config", None, None
            return UNRECOGNIZED, mode, pending, name
        if mode == "snmpv2":
            return self._snmpv2_line(words, mode, pending, name)
        if mode == "aaa":
            return self._aaa_line(words, mode, pending, name)
        return super()._line(text, mode, pending, name)

    def _snmpv2_line(self, words, mode, pending, name):
        if words in (["end"], ["exit"]):
            self.agent = pending
            return SNMP_UPDATED, "sys", None, None
        if words in (["abort"], ["quit"]):
            return "", "sys", None, None
        fields = {"contact": "Contact", "location": "Location", "ro-community": "RO Community",
                  "rw-community": "RW Community"}
        if len(words) == 2 and words[0] in fields:
            value = words[1]
            if words[0] == "ro-community" and self.store_community is not None:
                value = self.store_community
            pending[fields[words[0]]] = value
            pending["Status"] = "Enabled"  # documented: each of these lines enables the SNMPv2 agent
            return OK, mode, pending, name
        return UNRECOGNIZED, mode, pending, name

    def _aaa_line(self, words, mode, pending, name):
        if words in (["end"], ["exit"]):
            self.aaa_servers[name] = pending
            if self.lock_on_aaa_write:
                self.login_fails = True
            return AAA_SAVED % name + "\nYour changes have been saved.", "config", None, None
        if words in (["abort"], ["quit"]):
            return "No changes have been saved.", "config", None, None
        if len(words) == 2 and words[0] == "ip-addr":
            pending["ip"] = words[1]
            return OK, mode, pending, name
        if len(words) == 2 and words[0] == "port" and words[1].isdigit():
            pending["port"] = words[1]
            return OK, mode, pending, name
        return UNRECOGNIZED, mode, pending, name

    def _debug_line(self, words, mode, pending, name):
        if len(words) == 4 and words[0] == "restore" and words[1] in ("all", "failover", "policy"):
            change = self.tftp.get(words[3])
            if change is None:
                return "\n".join(RESTORE_PROGRESS + (RESTORE_FAILED,)), mode, pending, name
            self.restored.append(words[1:])
            if not self.restart_on_restore:
                # the controller answers the restore line and keeps running (no restart is observed)
                return "\n".join(RESTORE_PROGRESS), mode, pending, name
            self.uptime = "0d 0h 1m"
            change(self)
            # the controller restarts: the session ends without a prompt
            raise _Restarted()
        if words in (["quit"], ["exit"], ["end"]):
            return "", "enable", None, None
        return UNRECOGNIZED, mode, pending, name

    def _minrate(self, block, rate, ofdm=False):
        for field, value in zip(MINRATE_FIELDS, (MINRATE_LISTED_OFDM if ofdm else MINRATE_LISTED)[rate]):
            if self.keep_management_rate and field != "BSS Minrate":
                continue
            self._set(block, field, value)

    def _tuning(self, words, block):
        values = _block_values(block)
        ofdm, listed = values["OFDM-Only State"] == "Enabled", values["BSS Minrate"]
        if words in (["band-balancing"], ["no", "band-balancing"]):
            return BAND_REFUSED  # band balancing is off for the whole AP
        if words in (["load-balancing"], ["no", "load-balancing"]):
            self._set(block, "Load Balancing", "Disabled" if words[0] == "no" else "Enabled")
            return OK
        if words == ["ofdm-only"]:
            if ofdm or listed not in ("Disabled", "5.5 Mbps"):
                return NOT_MEASURED
            self._set(block, "OFDM-Only State", "Enabled")
            self._minrate(block, None, ofdm=True)  # a minimum rate of 5.5 is dropped without a word
            return OFDM_ENABLED + "\n" + OK
        if words == ["no", "ofdm-only"]:
            # the same answers while ofdm-only is already off
            if listed not in ("Disabled", "12.0 Mbps"):
                return NOT_MEASURED
            self._set(block, "OFDM-Only State", "Disabled")
            if listed == "12.0 Mbps":
                return OFDM_DISABLED_FOLLOWS + "\n" + OK
            self._minrate(block, None)
            return OFDM_DISABLED + "\n" + OK
        if words == ["no", "bss-minrate"]:
            if listed == "Disabled":
                return NOT_MEASURED if ofdm else OK
            self._minrate(block, None, ofdm)
            return (MINRATE_RESET_OFDM if ofdm else MINRATE_RESET) + "\n" + OK
        if len(words) == 2 and words[0] == "bss-minrate" and words[1] in MINRATE_LISTED:
            if ofdm and words[1] not in MINRATE_LISTED_OFDM:  # measured with 5.5, derived for 2
                return MINRATE_REFUSED_OFDM
            self._minrate(block, words[1], ofdm)
            return MINRATE_FOLLOWS + "\n" + OK
        if len(words) == 2 and words[0] == "directed-threshold":
            if words[1] not in map(str, range(1, 11)):
                return THRESHOLD_REFUSED
            self._set(block, "Directed MC/BC Threshold", words[1])
            return OK
        if words == ["no", "directed-threshold"]:
            self._set(block, "Directed MC/BC Threshold", "5")
            return OK
        return None

    def _wlan_line(self, words, block, text):
        answer = self._tuning(words, block)
        return answer if answer is not None else super()._wlan_line(words, block, text)

    def snapshot_state(self):
        """An independent copy of every state the E23 tests compare before, after and after the return."""
        return copy.deepcopy({"wlans": self.wlans, "agent": self.agent, "aaa": self.aaa_servers})


class _Restarted(AccessError):
    def __init__(self):
        super().__init__("interactive session failed after 1 lines: the session ended", 1)
