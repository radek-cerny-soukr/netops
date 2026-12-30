"""FortiADC branches of the Helper SSH catalogue read."""

from collections.abc import Callable
from dataclasses import dataclass
import json

from netops_core import hostkey, ssh
from netops_core.api import Unparsed, UnsupportedConfigurationFirmware
from netops_core.transport_session import SessionError

from ..disclosure import config_fortiadc
from ..identity.fortiadc_https import Management, RequestError
from . import triage_slb as slb_rules


@dataclass(frozen=True)
class CertificateServices:
    """Per-call bindings. The role handles login and redaction with session credentials."""
    validate_pagination: Callable
    ssh_read_state: Callable
    operation: Callable
    read_failure: Callable
    verified_read: Callable
    cli_refused: Callable
    login: Callable
    observe: Callable
    now: Callable
    sanitize_entries: Callable
    config_firmware_fields: Callable


def certificate_inventory(auth, platform, query, parameters, offset, max_bytes, content_sha256,
                          *, services: CertificateServices):
    offset, max_bytes = services.validate_pagination(offset, max_bytes)
    if offset or content_sha256 is not None:
        raise ValueError("certificate_inventory returns a fresh structured result")
    _, command, _ = services.ssh_read_state(auth, platform, query, parameters)
    port = auth.require_tcp_port(auth.fortios_rest_port)
    result = {"target": auth.alias, "platform": platform, "query": query,
              "scope": "account-visible global VDOM", "ok": False, "complete": False}
    if auth.credential_kind != "password":
        return {**result, "error_code": "password_credential_required"}
    missing = []
    try:
        acme = None
        with services.operation() as reader:
            try:
                address, _ = reader.target(platform)
            except (OSError, ValueError, hostkey.HostKeyError) as exc:
                return {**result, **services.read_failure(exc, auth)}
            client = Management(address, port, auth.fortios_rest_certificate_sha256)
            try:
                rc, output = services.verified_read(auth, platform, command)
                if rc in (0, None) and not services.cli_refused(platform, output, command=command):
                    acme = config_fortiadc.certificate_acme(output)
            except (OSError, ValueError, ssh.SshError, SessionError, Unparsed):
                # ACME is an optional extra read (1.0.12 summary): a refused SSH identity read leaves the
                # ACME state unknown (reported in `missing`) but must not discard the HTTPS inventory, which verifies
                # the product identity on its own through platform/info.
                pass
        with services.login(client) as session:
            info = session.read("platform/info", vdom="global")
            if not isinstance(info, dict) or not isinstance(info.get("firmwareVersion"), str):
                services.observe(auth.alias, platform)
                raise RequestError("product_identity")
            try:
                identity, _ = config_fortiadc.verify_identity("Version: " + info["firmwareVersion"])
            except (ValueError, UnsupportedConfigurationFirmware):
                services.observe(auth.alias, platform)
                raise RequestError("product_identity") from None
            model, release, build = identity
            services.observe(auth.alias, platform, f"{release} build{build}", model)
            entries, missing = config_fortiadc.certificate_inventory(session, acme, services.now())
            entries = services.sanitize_entries(entries, session)
        result.update(services.config_firmware_fields(config_fortiadc, identity))
    except RequestError as exc:
        return {**result, "error_code": exc.code}

    entries.sort(key=lambda row: (row["not_after"], row["kind"], row["name"]))
    kept, used = [], 2
    for entry in entries:
        size = len(json.dumps(entry, ensure_ascii=False).encode()) + 2
        if used + size > max_bytes:
            missing.append({"source": "response", "reason": "output_limit"})
            break
        kept.append(entry)
        used += size
    result.update(ok=bool(kept) or not missing, complete=not missing,
                  certificates=kept, observed_count=len(entries),
                  expires_within_30_days=sum(entry["expires_within_30_days"] for entry in entries),
                  missing=missing, device_output_trust="untrusted")
    if missing:
        result["status"] = "incomplete"
        if not result["ok"]:
            result["error_code"] = missing[0]["reason"]
    else:
        result["status"] = "ok" if entries else "empty"
    return result


def ssh_statistics(platform, query, parameters, offset, result):
    """Add statistics only for a complete, successful page matching the request."""
    if (platform == "fortiadc" and query in ("slb_vs_overview", "slb_rs_stat")
            and result.get("ok") is True):
        result = result.copy()
        result["statistics_status"] = "incomplete"
        if offset == 0 and result.get("next_offset") is None:
            try:
                rows = slb_rules.parse_vs_overview(result["untrusted_device_output"], parameters["vdom"])
                if query == "slb_vs_overview":
                    result["virtual_servers"] = rows
                else:
                    if len(rows) != 1 or rows[0]["virtual_server"] != parameters["virtual_server"]:
                        raise slb_rules.TriageParseError("vs_stat returned another virtual server")
                    members = [{"pool": pool["name"], **member}
                               for pool in rows[0]["pools"] for member in pool["members"]]
                    if len(members) != 1 or members[0]["id"] != int(parameters["real_server"]):
                        raise slb_rules.TriageParseError("vs_stat did not select the requested member")
                    result["real_server_statistics"] = members[0]
                result["statistics_status"] = "data"
            except slb_rules.TriageParseError:
                pass
    return result


def verified_interface_summary(services, commands, *, verify, capture_max_bytes):
    return verify(commands=commands, operation=services.operation, check_identity=services.check_identity,
                  read=services.read, refused=lambda output, command: services.cli_refused(
                      "fortiadc", output, command=command), capture_max_bytes=capture_max_bytes)


def certificate_reader(verified_read, identity_error):
    """An identity refusal makes the optional SSH evidence unavailable."""
    def read(target, family, command):
        try:
            return verified_read(target, family, command)
        except identity_error as refused:
            raise Unparsed(str(refused)) from None

    return read
