from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
import secrets
import stat
import subprocess
import sys
from . import __version__, access_tokens, state_key
from .bootstrap import demote, prepare, python_command
from .certificates import create_ca, server_name, renew
from netops_core.pseudonym import ROOT_BYTES as PSEUDONYM_ROOT_BYTES, ROOT_FILE as PSEUDONYM_ROOT_FILE
from .files import STATE, UIDS, check_regular, read_private, write_private
from .state import read_state_settings, validate_syslog_host

WARNING = "Local audit is discouraged but permitted. It stores inputs and outputs; disk usage can grow quickly with NetOps use."
NONINTERACTIVE = "init needs an interactive terminal (docker compose run --rm netops init), or choose the audit explicitly: --audit local --accept-local-audit, or --audit syslog --syslog-host HOST [--syslog-port PORT]"
PLACEHOLDER_NAME = "replace-me-with-certificate-dns-name"
PLACEHOLDER = "NETOPS_SERVER_NAME is still the env.example placeholder; set it in .env to the exact DNS name your MCP clients will use"

# Always trusted: loopback inside the container (the healthcheck, commands run with docker compose exec) and
# NETOPS_BIND_IP, the source address of a client on the Docker host that connects to the published port.
LOOPBACK_SOURCES = ("127.0.0.0/8", "::1/128")
TRUSTED_SOURCES_HINT = ("NETOPS_TRUSTED_SOURCES must list IP addresses or networks in CIDR notation without host bits, "
                        "separated by commas (for example 192.0.2.10,198.51.100.0/24,2001:db8::/64)")


def trusted_sources(value=None):
    """Reserve connections for NETOPS_TRUSTED_SOURCES, loopback and any specific bind address."""
    value = os.environ.get("NETOPS_TRUSTED_SOURCES", "") if value is None else value
    networks = []
    for item in [part.strip() for part in value.split(",")]:
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item))
        except ValueError:
            raise ValueError(TRUSTED_SOURCES_HINT + "; not valid: " + item[:64]) from None
    networks.extend(ipaddress.ip_network(item) for item in LOOPBACK_SOURCES)
    try:
        bind = ipaddress.ip_address(os.environ.get("NETOPS_BIND_IP", ""))
    except ValueError:
        bind = None
    if bind is not None and not bind.is_unspecified and not any(bind in network for network in networks):
        networks.append(ipaddress.ip_network(bind))
    return tuple(networks)


def changed_identity(settings):
    name = os.environ.get("NETOPS_SERVER_NAME", "")
    if name and name.encode("idna").decode("ascii").lower() != settings["server_name"].encode("idna").decode("ascii").lower():
        return ("NETOPS_SERVER_NAME is " + name + " but the instance CA and certificate are bound to " + settings["server_name"]
                + "; restore the previous value: the server name is fixed at init and a different name needs a new instance")
    return None

def check_start(settings, directory):
    from .audit import RECOVER_HINT, audit_limits, incomplete_tail, rejection_snapshot
    from .certificates import verify_pairs
    audit_limits(settings["audit"])
    trusted_sources()
    audit_directory = directory / "gateway" / "audit"
    try:
        info = audit_directory.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and (not stat.S_ISDIR(info.st_mode) or info.st_uid != UIDS["gateway"] or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("Unsafe audit directory ownership or permissions")
    rejection_snapshot(audit_directory, UIDS["gateway"])
    if settings["audit"]["mode"] == "local" and any(incomplete_tail(path, owner=UIDS["gateway"]) for path in audit_directory.glob("*.jsonl")):
        raise ValueError("Incomplete final audit record; " + RECOVER_HINT)
    problem = changed_identity(settings)
    if problem:
        raise ValueError(problem)
    verify_pairs()

def connection(settings):
    name = settings["server_name"]
    if ":" in name:
        name = "[" + name + "]"
    port = os.environ.get("NETOPS_PORT", "") or str(settings["external_port"])
    url = "https://" + name + ":" + port + "/mcp"
    print("MCP URL: " + url)
    print("Authorization: Bearer ${NETOPS_TOKEN}")
    print("Export the public CA: docker compose run --rm -T netops ca > netops-ca.pem (add -p <instance> before run for an additional instance)")
    print("Claude Code: NODE_EXTRA_CA_CERTS=/absolute/path/netops-ca.pem")
    print("Codex: CODEX_CA_CERTIFICATE=/absolute/path/netops-ca.pem")
    print("Other MCP clients: configure HTTPS Streamable HTTP, the CA certificate and Authorization from NETOPS_TOKEN.")
    print("No token value is included in this output.")
    from .certificates import ca_notice
    print(ca_notice()[0])

def choose_audit(args):
    audit_mode = args.audit
    warned = False
    try:
        if audit_mode is None:
            host = input("TLS syslog receiver (recommended; leave blank to choose local audit): ").strip(" ")
            if host:
                audit_mode = "syslog"
                try:
                    syslog_port = int(input("TLS syslog port [6514]: ").strip() or "6514")
                except ValueError:
                    raise ValueError("Syslog port must be a decimal port number") from None
                audit = {"mode": "syslog", "host": host, "port": syslog_port}
            else:
                print(WARNING)
                warned = True
                if input("Type LOCAL to accept local audit: ").strip() != "LOCAL":
                    raise ValueError("Local audit was not explicitly accepted")
                audit_mode = "local"
    except EOFError:
        raise ValueError(NONINTERACTIVE) from None
    if audit_mode == "local":
        if args.audit == "local" and not args.accept_local_audit:
            raise ValueError("Noninteractive local audit requires --accept-local-audit")
        if not warned:
            print(WARNING)
        audit = {"mode": "local"}
    elif args.audit == "syslog":
        if not args.syslog_host:
            raise ValueError("--syslog-host is required")
        audit = {"mode": "syslog", "host": args.syslog_host, "port": args.syslog_port}
    if audit["mode"] == "syslog":
        validate_syslog_host(audit["host"])
        if not 1 <= int(audit["port"]) <= 65535:
            raise ValueError("Syslog port must be between 1 and 65535")
    audit.update({"budget_bytes": args.audit_budget, "segment_bytes": 16777216, "retention_seconds": 604800})
    if audit["mode"] == "local":
        print("Audit budget: " + str(args.audit_budget) + " bytes. Local audit reserves half for the read token "
              "and all delegated Auditor profiles together. Other records share the rest. "
              "A segment rotates when a write would exceed 16 MiB or half the group's budget, "
              "whichever is smaller. Each write removes "
              "rotated segments in that group older than seven days, then the oldest remaining "
              "rotated segments as needed to stay within budget. Measure workload before choosing capacity.")
    else:
        print("Audit queue budget: " + str(args.audit_budget) + " bytes for records not yet delivered to the syslog receiver; when it is full, new operations are refused. Measure workload before choosing capacity.")
    return audit


def initialize(args):
    bind = os.environ.get("NETOPS_BIND_IP", "")
    name = os.environ.get("NETOPS_SERVER_NAME", "")
    if not bind or not name:
        raise ValueError("NETOPS_BIND_IP and NETOPS_SERVER_NAME are required; NetOps never chooses a host bind address implicitly")
    try:
        ipaddress.ip_address(bind)
    except ValueError:
        raise ValueError("NETOPS_BIND_IP must be a valid explicit IP address") from None
    trusted_sources()
    validate_name(name)
    try:
        port = int(os.environ.get("NETOPS_PORT", "8443"))
    except ValueError:
        raise ValueError("NETOPS_PORT must be a decimal port number") from None
    validate_limits(port, args.audit_budget, args.syslog_port)
    if os.geteuid() != 0:
        raise ValueError("Initialization and the short start bootstrap require the declared container user and capabilities")
    with initialization_lock():
        return _initialize(args, name, port)


def validate_name(name):
    server_name(name)
    if name.encode("idna").decode("ascii").lower() == PLACEHOLDER_NAME:
        raise ValueError(PLACEHOLDER)


def validate_limits(port, budget, syslog_port):
    if not 1 <= port <= 65535:
        raise ValueError("NETOPS_PORT must be between 1 and 65535")
    if budget < 16777216:
        raise ValueError("Audit budget must be at least 16 MiB")
    if not 1 <= syslog_port <= 65535:
        raise ValueError("Syslog port must be between 1 and 65535")


@contextmanager
def initialization_lock():
    # A new volume has no gateway/instance.lock yet. Serialize init and import on the volume itself.
    fd = os.open(STATE, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def initialized():
    return os.path.lexists(STATE / "gateway" / "config.json")


def partial_state(*, strict=False):
    # Keep init's original identity check. Import also refuses unrelated files, even in an unused role.
    gateway = STATE / "gateway"
    if any((gateway / name).exists() for name in ("ca.key", "ca.pem", "token")):
        return True
    if strict:
        return any(item.name not in UIDS or item.is_symlink() or not item.is_dir() or any(item.iterdir())
                   for item in STATE.iterdir())
    return any(gateway.glob(".import-*"))


def write_pseudonym_root(directory):
    write_private(directory / PSEUDONYM_ROOT_FILE, secrets.token_bytes(PSEUDONYM_ROOT_BYTES), UIDS["helper"])


def empty_admin(directory):
    return {"version": 1, "state_dir": str(directory / "changes"),
            "audit_file": str(directory / "operations.jsonl"), "devices": {}}


def _initialize(args, name, port):
    config = STATE / "gateway" / "config.json"
    if initialized():
        settings = read_state_settings(STATE)
        problem = changed_identity(settings)
        if problem:
            raise ValueError(problem)
        connection(settings)
        print("Already initialized; CA, token and data preserved.")
        return 0
    prepare()
    if partial_state():
        raise ValueError("Partial initialization found; inspect it explicitly rather than silently replacing identities")
    audit = choose_audit(args)
    settings = {"version": 1, "product_version": __version__, "server_name": name, "external_port": port, "admin_enabled": not args.disable_admin, "audit": audit}
    key = state_key.ensure(STATE)
    create_ca(name)
    renew(name, force=True)
    access_tokens.write(STATE, access_tokens.OWNER_FILE, secrets.token_urlsafe(48), replace=False)
    write_private(STATE / "helper" / "inventory.json", b'{"version":2,"devices":[]}\n', UIDS["helper"])
    state_key.seal_file(STATE / "helper" / "vault.json", b'{"version":2,"credentials":{}}\n', "helper", state_key.VAULT_PURPOSE, value=key)
    write_pseudonym_root(STATE / "helper")
    state_key.seal_file(STATE / "admin" / "vault.json", b'{"version":2,"credentials":{}}\n', "admin", state_key.VAULT_PURPOSE, value=key)
    write_private(STATE / "auditor" / "config.json", b'{"tenant":"default","catalog":"fortios"}\n', UIDS["auditor"])
    admin = empty_admin(STATE / "admin")
    write_private(STATE / "admin" / "config.json", json.dumps(admin).encode(), UIDS["admin"])
    subprocess.run([*python_command(), "-c", "from netops_auditor.store import Store; import sys; Store(sys.argv[1]).close()", str(STATE / "auditor" / "store.sqlite")], preexec_fn=lambda: demote(UIDS["auditor"]), check=True)
    # A read-only export immediately after init must be able to lock the instance.
    write_private(config.parent / "instance.lock", b"", UIDS["gateway"])
    write_private(config, json.dumps(settings).encode(), UIDS["gateway"])
    connection(settings)
    print("State key: " + str(state_key.key_path()) + " in the container, netops-key/" + state_key.KEY_NAME + " beside compose.yaml on the host. Encryption covers role vaults, CA keys and owner and read tokens. Full backups still contain plaintext secrets such as server.key. Keep backups private and back up the key directory separately. A restore needs both.")
    print("No network device is enrolled. Configure role inventory and credentials explicitly before device operations.")
    return 0
