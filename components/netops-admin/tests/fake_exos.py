from __future__ import annotations

import datetime
import re
import shlex
from pathlib import Path
from types import SimpleNamespace

from fake_fortios import DeviceRefused

from netops_admin.access import AccessError

FIRMWARE = "33.7.1.6"
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
NOT_INLINE_POWER_RC = 250
FIXTURES = Path(__file__).parent / "fixtures" / "exos_port_poe"
MANAGEMENT_FIXTURES = FIXTURES.parent / "exos_switch_vlan_admin" / "x440"


def fixture(name: str) -> str:
    """An anonymised output measured on X435-8P-4S or X440-G2-12p-10G4 (33.7.1.6-patch1-11)."""
    return (FIXTURES / name).read_text(encoding="utf-8")


def counted(answer: str) -> str:
    """The answer of show configuration difference ... | count: the comparison followed by Total lines: N, the
    number of its lines (Total lines: 0 when the files match), measured on X440-G2 33.7.1.6-patch1-11
    (fixtures/exos_live_1018/x440g2-33.7.1.6__difference-exec.txt)."""
    if answer and not answer.endswith("\n"):
        answer += "\n"
    return answer + "Total lines: %d\n" % len(answer.splitlines())


def without_management_vr(listing: str) -> str:
    listing = re.sub(r"^VR-Mgmt .*\n", "", listing, flags=re.M)
    return re.sub(r"^(Total (?:System )?VRs +: +)3\b", r"\g<1>2", listing, flags=re.M)


def _row(template: str, key: str, row: str) -> str:
    """Replace the row of the measured test port in a measured table by the row of another port."""
    lines = template.splitlines()
    index = next(number for number, line in enumerate(lines) if line.split()[:1] in (["8"], ["10"]))
    lines[index] = row
    return "\n".join(lines) + "\n"


# The thttpd module with HTTP turned off. A whole dump prints the thttpd module; a dump without it and without
# an HTTP command leaves exos.mgmt.http-enabled not evaluated and the audit gate refuses it.
HTTP_OFF_MODULE = "#\n# Module thttpd configuration.\n#\ndisable web http\n"


class FakeExos:
    def __init__(self, hostname="sw-lab", *, vr_profile="x440"):
        self.hostname = hostname
        self.firmware = FIRMWARE
        self.vr_profile = vr_profile
        self.dump_model = "X440G2-12p-10G4"
        # A whole dump prints the thttpd module (HTTP runs by default); this switch has HTTP turned off.
        self.thttpd = ["disable web http"]
        self._clock = datetime.datetime(2026, 9, 23, 12, 0, 0)
        self.uptime = 0.0
        self.vlans = {
            "Default": {"tag": "1"},
            "DATA": {"tag": "10"},
            "spare": {"tag": "3990", "description": "unused"},
        }
        self.accounts = ["admin", "netops-rw"]
        self.account_hashes = {}
        self.port_strings = {"11": "Zyxel-5p", "12": "Uplink-SWB"}
        self.port_descriptions = {}
        self.port_numbers = [str(number) for number in range(1, 17)]
        self.foreign_session_users = []
        self.profiles, self.timers = {}, {}
        self.unsaved = False
        self.saves = 0
        self.credential = SimpleNamespace(login="netops-rw")
        self.fail_at_line = None
        self.drop_description = False
        self.timer_shift = 0
        self.body_override = None
        self.check_override = None
        self.check_unreadable = False
        self.refuse_save = False
        self.on_apply = None
        self.unreadable = False
        self.applied_blocks = []
        self.timer_stuck = False
        self.run_seconds = 0
        self.history, self.runs = [], []
        self.persistent_mode = True
        # port admin state: in the configuration (persistent CLI mode only) and in operation, as measured
        self.ports_disabled, self.ports_down = set(), set()
        # inline power: ports 1-12 have PoE (X440-G2-12p-10G4), 13-16 have none
        self.poe_ports = {str(number) for number in range(1, 13)}
        self.poe_disabled, self.poe_off, self.poe_since = set(), set(), {}
        self.powered_devices = set()
        self.poe_off_delay, self.poe_on_delay, self.pd_seconds = 1, 3, 5
        self.poe_stuck_off = False
        # port -> a measured "show inline-power info detail" answer, given verbatim instead of the simulated one
        self.poe_detail_measured = {}
        self.poe_detail_templates = {}
        self.ssh_client_port = "1"
        self.lldp_text = fixture("x440__03-lldp.out")
        self.fdb_text = fixture("x440__02-show-fdb.out")

    @property
    def clock(self):
        return self._clock

    @clock.setter
    def clock(self, value):
        for timer in self.timers.values():
            if timer["next"] is not None and value < timer["next"]:
                timer["due"] = self.uptime + (timer["next"] - value).total_seconds()
        self._clock = value

    def advance(self, seconds):
        self._clock += datetime.timedelta(seconds=seconds)
        self.uptime += seconds
        self._fire()

    def _fire(self):
        for name, timer in self.timers.items():
            if timer["next"] is not None and self.uptime >= timer["due"] and not self.timer_stuck:
                timer["next"] = None
                self.history.append((name, timer["profile"], timer["due"]))
                self.runs.append((timer["due"] + self.run_seconds, self.profiles.get(timer["profile"], [])))
        while self.runs and self.uptime >= self.runs[0][0]:
            self._run(self.runs.pop(0)[1], automatic=True)

    def _run(self, lines, automatic=False):
        self.persistent_mode = not automatic
        self.ignore_errors = not automatic
        for line in lines:
            if not self._command(shlex.split(line), automatic) and not self.ignore_errors:
                break

    def _command(self, words, automatic):
        if words == ["configure", "cli", "mode", "persistent"]:
            self.persistent_mode = True
            return True
        if words == ["configure", "cli", "mode", "scripting", "ignore-error"]:
            self.ignore_errors = True
            return True
        if words[:2] == ["create", "vlan"] and len(words) == 5 and words[3] == "tag":
            if words[2] in self.vlans:
                return False
            self.vlans[words[2]] = {"tag": words[4]}
        elif words[:2] == ["configure", "vlan"] and len(words) == 5 and words[3] == "description":
            if words[2] not in self.vlans:
                return False
            if not (self.drop_description and not automatic):
                self.vlans[words[2]]["description"] = words[4]
        elif words[:2] == ["unconfigure", "vlan"] and words[3:] == ["description"]:
            if words[2] not in self.vlans:
                return False
            self.vlans[words[2]].pop("description", None)
        elif words[:2] == ["delete", "vlan"] and len(words) == 3:
            if self.vlans.pop(words[2], None) is None:
                return False
        elif words[:2] == ["configure", "ports"] and len(words) == 5 and words[3] == "display-string":
            self.port_strings[words[2]] = words[4]
        elif words[:2] == ["unconfigure", "ports"] and words[3:] == ["display-string"]:
            self.port_strings.pop(words[2], None)
        elif words[:2] == ["configure", "ports"] and len(words) == 5 and words[3] == "description-string":
            self.port_descriptions[words[2]] = words[4]
        elif words[:2] == ["unconfigure", "ports"] and words[3:] == ["description-string"]:
            self.port_descriptions.pop(words[2], None)
        elif words[:2] in (["disable", "ports"], ["enable", "ports"]) and len(words) == 3:
            if words[2] not in self.port_numbers:
                return False
            down = words[0] == "disable"
            (self.ports_down.add if down else self.ports_down.discard)(words[2])
            if self.persistent_mode:
                (self.ports_disabled.add if down else self.ports_disabled.discard)(words[2])
        elif words[:3] in (["disable", "inline-power", "ports"], ["enable", "inline-power", "ports"]) and len(words) == 4:
            port = words[3]
            if port not in self.poe_ports:
                return False
            off = words[0] == "disable"
            if off != (port in self.poe_off):
                (self.poe_off.add if off else self.poe_off.discard)(port)
                self.poe_since[port] = self.uptime
            # measured: without persistent mode the configuration keeps "disable inline-power ports N"
            if self.persistent_mode:
                (self.poe_disabled.add if off else self.poe_disabled.discard)(port)
        elif words[:3] == ["create", "upm", "timer"] and len(words) == 4:
            self.timers[words[3]] = {"profile": None, "next": None, "due": None}
        elif words[:3] == ["configure", "upm", "timer"] and words[4:5] == ["profile"]:
            self.timers[words[3]]["profile"] = words[5]
        elif words[:3] == ["configure", "upm", "timer"] and words[4:5] == ["after"]:
            seconds = int(words[5]) + self.timer_shift
            self.timers[words[3]].update(next=self.clock + datetime.timedelta(seconds=seconds), due=self.uptime + seconds)
        elif words[:3] == ["delete", "upm", "timer"]:
            if self.timers.pop(words[3], None) is None:
                return False
        elif words[:3] == ["delete", "upm", "profile"]:
            if self.profiles.pop(words[3], None) is None:
                return False
        else:
            return False
        self.unsaved = True
        return True

    def apply(self, steps, spec):
        assert spec.anchor == ("%s." % self.hostname).encode("ascii")
        self._fire()
        self.applied_blocks.append(list(steps))
        if self.on_apply is not None:
            self.on_apply(self, steps)
        accepted, body, profile, plain = 0, None, None, 0
        for step in steps:
            if isinstance(step, tuple) and step[0] == "ask":
                if step[1] == "save configuration":
                    body = "save"
                else:
                    profile, body = step[1].split()[3], []
            elif isinstance(step, tuple) and step[0] == "raw":
                body.append(step[1])
            elif body == "save":
                assert step == "y"
                if self.refuse_save:
                    raise DeviceRefused(accepted)
                self.unsaved, body = False, None
                self.saves += 1
            elif body is not None:
                assert step == "."
                self.profiles[profile], body = list(self.body_override or body), None
                self.unsaved = True
            else:
                plain += 1
                self.persistent_mode = True
                if self.fail_at_line == plain or not self._command(shlex.split(step), False):
                    raise DeviceRefused(accepted)
            accepted += 1
        return accepted

    def login_prefix(self, spec):
        return b"*" if self.unsaved else b""

    def snapshot(self):
        self._fire()
        if self.unreadable:
            raise RuntimeError("snapshot unavailable")
        lines = ["#", "# Module aaa configuration.", "#"]
        for name in self.accounts:
            lines.append('create account admin %s encrypted "%s"' % (name, self.account_hashes.get(name, "$5$x$y")))
        lines += ["#", "# Module vlan configuration.", "#"]
        for name, attributes in self.vlans.items():
            if name != "Default":
                lines.append('create vlan "%s"' % name)
            if "description" in attributes:
                lines.append('configure vlan %s description "%s"' % (name, attributes["description"]))
            if name != "Default":
                lines.append("configure vlan %s tag %s" % (name, attributes["tag"]))
        if "DATA" in self.vlans:
            lines.append("configure vlan DATA add ports 1-4 untagged")
        for port, text in sorted(self.port_strings.items()):
            lines.append("configure ports %s display-string %s" % (port, text))
        lines += ['configure ports %s description-string "%s"' % item for item in sorted(self.port_descriptions.items())]
        lines += ["disable port %s" % port for port in sorted(self.ports_disabled)]
        lines += ["#", "# Module ems configuration.", "#", "configure syslog add 192.0.2.10:514 vr VR-Default local0",
                  "#", "# Module netTools configuration.", "#", "configure sntp-client primary 192.0.2.123 vr VR-Default",
                  "enable sntp-client", "#", "# Module snmpMaster configuration.", "#",
                  "#", "# Module poe configuration.", "#"]
        lines += ["disable inline-power ports %s" % port for port in sorted(self.poe_disabled)]
        lines += ["#", "# Module telnetd configuration.", "#", "disable telnet"]
        lines += ["#", "# Module thttpd configuration.", "#"] + self.thttpd + ["#", "# Module twamp configuration.", "#"]
        lines += ["#", "# Module upm configuration.", "#"]
        for name, body in self.profiles.items():
            lines.append("create upm profile %s" % name)
            lines.extend(body)
            lines += ["", "."]
        for name, timer in self.timers.items():
            lines.append("create upm timer %s" % name)
            if timer["profile"]:
                lines.append("configure upm timer %s profile %s" % (name, timer["profile"]))
        return "\n".join(lines) + "\n"

    def configuration(self):
        """The whole answer of show configuration: the snapshot between the first and the last module of the model."""
        end = "" if self.dump_model.startswith("X435") else "#\n# Module vpex configuration.\n#\n"
        return "#\n# Module devmgr configuration.\n#\n" + self.snapshot() + end

    def query(self, command):
        """The write-account query of the real access: a non-zero exit status is refused before any parser."""
        rc, text = self.query_status(command)
        if rc != 0:
            raise AccessError("query ended with exit status %s" % rc)
        return text

    def query_status(self, command):
        """Exit status and answer, as the real transport gives them (a port without PoE ends with 250)."""
        text = self.answer(command)
        if command.startswith("show inline-power info ports ") and "is not inline-power capable" in text:
            return NOT_INLINE_POWER_RC, text
        return 0, text

    def answer(self, command):
        self._fire()
        if command == "show switch":
            return "\nSysName:          %s\nCurrent Time:     %s\n" % (self.hostname, self.clock.strftime("%a %b %e %H:%M:%S %Y"))
        if command == "show session":
            if self.vr_profile == "x435":
                return fixture("x435__sessions.out")
            rows = ["*753        Wed Sep 23 17:18:01 2026 netop .. ssh2    sshKey        dis  192.0.2.9"]
            rows += [" %d        Wed Sep 23 10:11:01 2026 %-8s ssh2    sshKey        dis  192.0.2.8" % (400 + index, name)
                     for index, name in enumerate(self.foreign_session_users)]
            return "    #       Login Time               User     Type    Auth          Auth Location\n====\n" + \
                "\n".join(rows) + "\n"
        if command == "show ports no-refresh":
            rows = "".join("%-8s %-20s Default             E     R\n" % (port, self.port_strings.get(port, ""))
                           for port in self.port_numbers)
            return ("Port Summary\nPort     Display              VLAN Name           Port  Link  Speed  Duplex\n"
                    "#        String               (or # VLANs)        State State Actual Actual\n"
                    "=====\n%s=====\n   Port State: D-Disabled, E-Enabled\n" % rows)
        if command == "show lldp neighbors":
            return self.lldp_text
        if command == "show fdb":
            return self.fdb_text
        if command.startswith("show ports ") and command.endswith(" configuration no-refresh"):
            port = command.split()[2]
            if port not in self.port_numbers:
                return fixture("x435__47-disable-bad.out")
            state = "D" if port in self.ports_down else "E"
            return _row(fixture("x440__20-p-cfg-pre.out"), port,
                        "%-8s VR-Default %s       R   ON  ON    AUTO        AUTO                    UTP          "
                        % (port, state))
        if command.startswith("show inline-power info detail ports "):
            return self.poe_detail(command.split()[-1])
        if command.startswith("show inline-power info ports "):
            port = command.split()[-1]
            if port not in self.poe_ports:
                return "Port %s is not inline-power capable\n" % port
            return _row(fixture("x440__23-ip-info-pre.out"), port,
                        "%-7s %-15s ------      0.0       0      %s    None"
                        % (port, self.poe_state(port), "4.200" if self.poe_state(port) == "delivering" else "0.000"))
        if command == "show version":
            return "Image   : ExtremeXOS version %s by release-manager\n" % self.firmware
        if command == "show upm timers":
            rows = "".join("%-16s %-14s eo            %s\n" % (name, timer["profile"] or "", timer["next"].strftime(TIME_FORMAT))
                           if timer["next"] else "%-16s %-14s e\n" % (name, timer["profile"] or "")
                           for name, timer in self.timers.items())
            clock = "Current Time: %s\n" % self.clock.strftime(TIME_FORMAT) if self.timers else ""
            return "%s----\nUPM               Profile       Flags              Next Execution\n----\n%s----\n\nNumber of UPM Timers: %d\n" % (
                clock, rows, len(self.timers))
        if command == "show upm profile":
            return "====\nUPM Profile          Events                 Flags Ports\n====\n" + "".join(
                "%-20s UPM-Timer(%s e \n" % (name, name[:13]) for name in self.profiles) + "====\nNumber of UPM Profiles: %d\n" % len(self.profiles)
        if command.startswith("show upm profile "):
            name = command.split()[3]
            if name not in self.profiles:
                return "%% Invalid input detected at '^' marker.\n"
            return ("Created at : x\n\n************Profile Contents Begin************\n%s\n\n"
                    "************Profile Contents Ends*************\n\nProfile State: Enabled\n"
                    % "\n".join(self.profiles[name]))
        raise AssertionError("unexpected query %r" % command)

    def poe_state(self, port):
        since = self.poe_since.get(port)
        age = float("inf") if since is None else self.uptime - since
        if port in self.poe_off:
            return "searching" if age < self.poe_off_delay else "disabled"
        if self.poe_stuck_off or age < self.poe_on_delay:
            return "disabled"
        if port in self.powered_devices and (self.pd_seconds is not None and age >= self.pd_seconds):
            return "delivering"
        return "searching"

    def poe_detail(self, port):
        if port in self.poe_detail_measured:
            return self.poe_detail_measured[port]
        if port not in self.poe_ports:
            return "Port %s is not inline-power capable\n" % port
        text = self.poe_detail_templates.get(port)
        if text is None:
            text = fixture("x440__25-ip-info-detail-pre.out").replace("Port 10 ", "Port %-2s" % port, 1)
        state = self.poe_state(port)
        configured = "disabled" if port in self.poe_disabled else "enabled"
        text = text.replace("Configured Admin State: enabled", "Configured Admin State: %s" % configured)
        text = text.replace("Inline Power State    : searching", "Inline Power State    : %s" % state)
        return text.replace("MIB Detect Status     : searching", "MIB Detect Status     : %s" % state)

    def check_query_status(self, command):
        status = 250 if command == "show virtual-router" else 0
        if self.vr_profile == "x435" and command == "show iproute vr VR-Mgmt":
            status = 254
        return status, self.check_query(command)

    def check_query(self, command):
        self._fire()
        if self.check_unreadable:
            raise RuntimeError("check account unavailable")
        if command.startswith("show inline-power info detail ports "):
            return self.poe_detail(command.split()[-1])
        if command == "show virtual-router":
            return fixture(f"{self.vr_profile}__virtual-routers.out")
        if command == "show vlan":
            if self.vr_profile == "x435":
                return fixture("x435__show-vlan.out")
            return (FIXTURES.parent / "exos_switch_rest" / "x440__show-vlan.out").read_text()
        if command in ("show iproute vr VR-Default", "show iproute vr VR-Mgmt"):
            if self.vr_profile == "x435":
                return fixture("x435__route-" + command.split()[-1] + ".out")
            return (MANAGEMENT_FIXTURES / ("route-" + command.split()[-1] + ".txt")).read_text()
        client = "192.0.2.36" if self.vr_profile == "x435" else "192.0.2.9"
        if command == f"show iparp {client} vr VR-Default":
            text = (MANAGEMENT_FIXTURES / "arp-client.txt").read_text()
            return text.replace("192.0.2.9", client).replace(
                "Default          1  1\n", "Default          1  " + self.ssh_client_port + "\n")
        if command.startswith("show ports ") and command.endswith(" configuration no-refresh"):
            return self.answer(command)
        if command.startswith("show ports "):
            port = command.split()[2]
            if self.check_override is not None and port in self.check_override:
                text = self.check_override[port]
            elif port not in self.port_numbers:
                return "%% Invalid port number detected.\n"
            else:
                text = self.port_strings.get(port)
            admin = "\tAdmin state:\t%s with  auto-speed sensing  auto-duplex\n" % (
                "Disabled" if port in self.ports_down else "Enabled") if command.endswith(" information detail") else ""
            head = "Port:\t%s(%s):\n\tVirtual-router:\tVR-Default\n" % (port, text) if text else "Port:\t%s\n" % port
            description = self.port_descriptions.get(port)
            if description:
                head += '\tDescription String: "%s"\n' % description
            return head + admin + "\tStatic MAC-based VLANs:\tDisabled\n"
        key = command.split()[2]
        attributes = self.vlans.get(key)
        if self.check_override is not None and key in self.check_override:
            attributes = self.check_override[key]
        if attributes is None:
            return "                               ^\n%% Invalid numeric list detected at '^' marker.\n"
        return ("VLAN Interface with name %s created by user\n"
                "    Admin State:\t Enabled     Tagging:\t802.1Q Tag %s \n"
                "    Description:\t %s \n"
                "    Ports:   0. \t  (Number of active ports=0)\n"
                % (key, attributes["tag"], attributes.get("description", "None")))
