"""Regenerates the Ruckus Unleashed port-check fixtures of the strict disclosure layer.

``inputs`` builds the capture files (two real ``show config`` captures and variants of them).
``project`` runs the Unleashed ``show config`` allowlist of the product tree found through ``PYTHONPATH``
(the component ``src`` directories) over every capture and writes the text the configuration read returned,
and ``read-gates.out``: per capture, whether the configuration read and ``ssh_read config_settings`` of that tree
passed the reply on or refused it.
Run it once on the released 1.0.17 tree with ``--response-redaction`` (its output is the golden fixture) and
once on the 1.0.19 tree (its output is the standard text the strict layer projects).  The script is a fixture tool; no test imports it.

    python ruckus_port_golden.py inputs --out DIR --helper CAPTURE --auditor CAPTURE
    PYTHONPATH=<tree>/components/netops-core/src:<tree>/components/netops-helper/src \
        python ruckus_port_golden.py project --captures DIR --out DIR
"""

from __future__ import annotations

import argparse
from pathlib import Path

ESC = "\x1b"
CANARY = "CANARY-9f3k2-value"


def _replace_line(text: str, old: str, new: str) -> str:
    lines = text.split("\n")
    assert lines.count(old) == 1, old
    lines[lines.index(old)] = new
    return "\n".join(lines)


def _after(text: str, anchor: str, extra: list[str]) -> str:
    """Insert extra lines after the line equal to anchor (the first one)."""
    lines = text.split("\n")
    at = lines.index(anchor) + 1
    return "\n".join(lines[:at] + extra + lines[at:])


def variants(helper: str, auditor: str) -> dict[str, str]:
    assert helper.startswith("show config\n") and auditor.startswith("show config\n")
    out = {"real-helper": helper, "real-auditor": auditor}

    # A heading wrapped by terminal sequences, a label split by one, a heading in a kept and a withheld block.
    ansi = helper
    ansi = _replace_line(ansi, "NTP:", f"{ESC}[1mNTP:{ESC}[0m")
    ansi = _replace_line(ansi, "Telnet Server:", f"Telnet{ESC}[0m Server:")
    ansi = _replace_line(ansi, "LWAPP:", f"{ESC}[32mLWAPP:{ESC}[0m")
    ansi = _after(ansi, "Identity:", [f"  Pass{ESC}[0mword= {CANARY}-ansi", f"{ESC}[1m  Name= visible-name{ESC}[0m"])
    out["ansi"] = ansi

    # Lines that look like headings or settings but are not top-level headings of the block they sit in.
    look = helper
    look = _after(look, "Log:", ["  NTP:", "\tWLAN Group:", "    Venue:", "  Protocol Mode= IPv6-Only"])
    look = _after(look, "Internet Check:", ["  NTP:", "  Identity:", "  Protocol Mode= IPv6-Only", "  Name= hidden-name"])
    look = _after(look, "login warning:", [" Log:", " AAA:"])
    out["lookalike"] = look

    # Top-level lines that are not headings, headings with odd spelling, a section a later release may add.
    odd = helper
    odd = _after(odd, "Log:", ["Protocol Mode= IPv6-Only", "  Setting= kept-after-protocol-mode"])
    odd = _after(odd, "Telnet Server:", ["Telemetry= on", "  Detail= withheld-detail", "", "Identity : x", "  Name= odd"])
    odd = _after(odd, "FTP Server:", ["Future Feature:", "  Mode= enabled", "", "NTP: ", "  Server= trailing-space-heading", ""])
    odd = _after(odd, "Static Route:" if "Static Route:" in odd.split("\n") else "AAA:",
                 ["Identity: not-a-heading", "  Name= name-of-nonheading", "SNMP Agent :", "  Enabled= x"])
    odd = odd.rstrip("\n")  # no trailing newline
    out["odd-headings"] = odd

    # Secret labels, the public states and an empty secret label in kept blocks and in a withheld one.
    labels = helper
    labels = _after(labels, "Identity:", [
        f"  Passphrase = {CANARY}-passphrase", f"  Token: {CANARY}-token", "  Dynamic PSK = Enabled",
        "  Guest Friendly Key = Disabled  ", f"  Guest Friendly Key = Enabled {CANARY}-after-state",
        "  Management Passwd="])
    labels = _after(labels, "Management ACL:", [f"  Admin Password = {CANARY}-password", "  Key Index = 1"])
    labels = _after(labels, "Internet Check:", [f"  Secret= {CANARY}-withheld"])
    out["labels"] = labels

    # No device echo, leading blank lines of a block, whitespace-only lines.
    plain = helper.split("\n", 1)[1]
    plain = _after(plain, "Identity:", ["   ", "\t", ""])
    plain = _after(plain, "Internet Check:", ["   ", ""])
    out["no-echo"] = plain

    # An indented line before the first heading: as the first line, and after the device echo.
    out["indented-first"] = "  Orphan= first-line-before-any-heading\n" + helper.split("\n", 1)[1]
    out["indented-after-echo"] = "show config\n  Orphan= line-after-the-echo\n" + helper.split("\n", 1)[1]

    # A device echo of another command, and a refusal text.
    out["other-command"] = "show config extra\n" + helper.split("\n", 1)[1]
    out["refused"] = "show config\nThe command or parameter is invalid.\nruckus(config)# \n"
    # Replies that are not a configuration: the refusal the read recognises, an empty reply, a pager prompt
    # alone, terminal noise (controls, blank and indented stray lines).
    out["unrecognized"] = "show config\nThe command is either unrecognized or incomplete. To view a list of commands, type help.\n"
    out["empty"] = ""
    out["pager"] = f"show config\n--More--{ESC}[8D{ESC}[K\n"
    out["noise"] = f"{ESC}[2J{ESC}[H\n   \n\x07\n  ----\n\t\n"
    return out


def command_inputs(args: argparse.Namespace) -> None:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    helper = Path(args.helper).read_bytes().decode("utf-8")
    auditor = Path(args.auditor).read_bytes().decode("utf-8")
    for name, text in variants(helper, auditor).items():
        (out / (name + ".out")).write_bytes(text.encode("utf-8"))


def command_project(args: argparse.Namespace) -> None:
    from netops_core.plugins.ru.read import wifi_parse_ruckus as wifi_parse
    from netops_helper.engine import _cli_refused
    from netops_helper.sanitize import redact_response, redact_ruckus_secrets, ruckus_config_allowlist

    def final(text: str) -> str:
        # 1.0.17 passed the allowlisted text through the response redaction (``_redact_output``); the
        # 1.0.19 configuration read stores the allowlisted text as it is.
        return redact_response(text, ()) if args.response_redaction else text

    def config_read(capture: str, text: str) -> str:
        # The gates of the configuration read after the device reply (rc 0): the CLI refusal, then the section
        # parser over the allowlisted text (missing public sections or unparsed lines refuse the read).
        if _cli_refused("ruckus_unleashed", capture, command="show config"):
            return "device_cli_error"
        parsed = wifi_parse.parse_ruckus_config(text)
        return "incomplete_output" if parsed["incomplete"] or parsed["unparsed_count"] else "ok"

    def config_settings(capture: str) -> str:
        # ssh_read config_settings replaced a reply the CLI refused by an empty text before the allowlist.
        return "empty" if _cli_refused("ruckus_unleashed", redact_ruckus_secrets(capture, ()),
                                       command="show config") else "allowlist"

    captures, out = Path(args.captures), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    gates = []
    for path in sorted(captures.glob("*.out")):
        capture = path.read_bytes().decode("utf-8")
        # Configuration read: the allowlist over the capture.
        text = final(ruckus_config_allowlist(capture, ()))
        # Search read config_settings: the secret label rule first, then the allowlist.
        search = ruckus_config_allowlist(redact_ruckus_secrets(capture, ()), ())
        crlf = final(ruckus_config_allowlist(capture.replace("\n", "\r\n"), ()))
        assert crlf == text, path.name + ": CRLF input changes the result"
        assert final(search) == text, path.name + ": the two read paths differ"
        (out / path.name).write_bytes(text.encode("utf-8"))
        gates.append(f"{path.stem} config_read={config_read(capture, text)} config_settings={config_settings(capture)}\n")
    # The verdict of both reads per capture; not a capture, so the file is outside ``captures``' names.
    (out / "read-gates.out").write_bytes("".join(gates).encode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    inputs = sub.add_parser("inputs")
    inputs.add_argument("--out", required=True)
    inputs.add_argument("--helper", required=True)
    inputs.add_argument("--auditor", required=True)
    inputs.set_defaults(run=command_inputs)
    project = sub.add_parser("project")
    project.add_argument("--captures", required=True)
    project.add_argument("--out", required=True)
    project.add_argument("--response-redaction", action="store_true",
                         help="pass the allowlisted text through the response redaction (the 1.0.17 read)")
    project.set_defaults(run=command_project)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
