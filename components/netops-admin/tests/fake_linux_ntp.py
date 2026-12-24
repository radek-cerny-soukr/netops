"""Time commands of the simulated host (fake_linux): systemd-timesyncd and chrony."""

from __future__ import annotations

from pathlib import Path

from fake_linux import load_state, save_state


def timedatectl(root, account, argv):
    if argv == ["show-timesync", "-p", "SystemNTPServers"]:
        return 0, "SystemNTPServers=%s\n" % " ".join(load_state(root)["ntp"]), ""
    return None


def timesyncd_servers(root):
    servers = []
    directory = Path(root) / "etc/systemd/timesyncd.conf.d"
    for path in sorted(directory.glob("*.conf")) if directory.exists() else ():
        for line in path.read_text().splitlines():
            if line.startswith("NTP="):
                servers.extend(line[4:].split())
    return servers


# --- chrony -----------------------------------------------------------------------------------------------------------

def is_fedora(root):
    return "ID=fedora" in (Path(root) / "etc/os-release").read_text().splitlines()


def chrony_config(root):
    return Path(root) / ("etc/chrony.conf" if is_fedora(root) else "etc/chrony/chrony.conf")


def run_chrony(host, pool="2.debian.pool.ntp.org", sources=()):
    """chrony instead of systemd-timesyncd, with the main file of the system as it is installed (measured): Fedora has
    no confdir and no /etc/chrony.d; the others load /etc/chrony/conf.d and /etc/chrony/sources.d. The service is
    chronyd on Fedora; elsewhere it is chrony and chronyd is its alias."""
    fedora = is_fedora(host.root)
    lines = ["# the main file of the system", *(["pool %s iburst" % pool] if pool else []),
             "sourcedir /run/chrony-dhcp"]
    if not fedora:
        for name in ("conf.d", "sources.d"):
            host.path("/etc/chrony/" + name).mkdir(parents=True, exist_ok=True)
        lines += ["sourcedir %s/etc/chrony/sources.d" % host.root, "makestep 1 3",
                  "confdir %s/etc/chrony/conf.d" % host.root]
    chrony_config(host.root).write_text("\n".join(lines) + "\n")
    if sources:
        host.path("/etc/chrony/sources.d/site.sources").write_text("".join(line + "\n" for line in sources))
    host.update(services={**host.state["services"], "systemd-timesyncd": "inactive", "chronyd": "active",
                          "chrony": "inactive" if fedora else "active"})
    host.update(chrony_loaded=loaded(host.root))


def expanded(path):
    """The lines of a configuration file with the files of its confdir directories in place, without comments."""
    for line in Path(path).read_text().splitlines():
        words = line.split()
        if not words or words[0][0] in "#!;%":
            continue
        if words[0].lower() == "confdir":
            for name in sorted(found for directory in words[1:] for found in Path(directory).glob("*.conf")):
                yield from expanded(name)
        else:
            yield line


def loaded(root):
    """The configured servers chronyd uses after its start, the ones of the sourcedir directories included."""
    lines = list(expanded(chrony_config(root)))
    for line in list(lines):
        words = line.split()
        if words[0] == "sourcedir":
            for path in sorted(Path(words[1]).glob("*.sources")):
                lines += [item for item in path.read_text().splitlines() if item.strip()]
    return [line.split()[1] for line in lines if line.split()[0].lower() in ("server", "pool", "peer")]


def chronyd(root, account, args):
    """chronyd -p: the configuration without the sources of a sourcedir; exit status 1 for a file the account cannot
    read, after the lines read before it (both measured)."""
    if args != ["-p"] or not chrony_config(root).exists():
        return None
    out = []
    try:
        for line in expanded(chrony_config(root)):
            out.append(line.replace(str(root), "") + "\n")
    except PermissionError:
        return 1, "".join(out), "Fatal error : Could not open a configuration file : Permission denied\n"
    return 0, "".join(out), ""


def chrony_service(root, command, unit):
    state = load_state(root)
    known = chrony_config(root).exists() and (unit == "chronyd.service" or not is_fedora(root))
    if command == "is-active":
        value = state["services"].get(unit[:-len(".service")], "inactive") if known else "inactive"
        return (0 if value == "active" else 3 if known else 4), value + "\n", ""
    if not known:
        return 5, "", "Failed to restart %s: Unit %s not found.\n" % (unit, unit)
    names = ("chronyd",) if is_fedora(root) else ("chrony", "chronyd")
    servers = loaded(root)
    # chrony_rejects: chronyd does not start with this server in its configuration
    failed = state.get("chrony_rejects") in servers
    state["restarts"].append(unit)
    state["services"].update(dict.fromkeys(names, "failed" if failed else "active"))
    state["chrony_loaded"] = [] if failed else servers
    save_state(root, state)
    return (1, "", "Job for %s failed.\n" % unit) if failed else (0, "", "")


def systemctl(root, account, args):
    if len(args) == 2 and args[0] in ("is-active", "restart") and args[1] in ("chrony.service", "chronyd.service"):
        return chrony_service(root, *args)
    if args not in (["restart", "systemd-timesyncd"], ["try-restart", "systemd-timesyncd"]):
        return None
    state = load_state(root)
    state["restarts"].append("systemd-timesyncd")
    state["ntp"] = timesyncd_servers(root)
    save_state(root, state)
    return 0, "", ""


COMMANDS = {"timedatectl": timedatectl, "systemctl": systemctl, "chronyd": chronyd}
PROGRAMS = ("timedatectl", "chronyd")
PATHS = {"/usr/sbin/chronyd": "chronyd"}


def handle(root, account, program, args):
    """The answer (exit status, stdout, stderr) of a command of this family, None for any other command."""
    command = COMMANDS.get(program)
    return None if command is None else command(root, account, args)
