"""Account-visible FortiADC certificate validity from pinned management HTTPS."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from functools import cache
import time

from netops_core.fortiadc_https import Management, RequestError, certificate_date


CERTIFICATES = {
    "local": "system_certificate_local",
    "intermediate-ca": "system_certificate_intermediate_ca",
    "ca": "system_certificate_ca",
}
GROUPS = (
    ("local-cert-group", "system_certificate_local_cert_group",
     {"local_cert": "local", "extra_local_cert": "local", "intermediate_cag": "intermediate-ca-group",
      "extra_intermediate_cag": "intermediate-ca-group"}),
    ("intermediate-ca-group", "system_certificate_intermediate_ca_group", {"intermediate_ca": "intermediate-ca"}),
    ("certificate-verify", "system_certificate_certificate_verify", {"ca": "ca"}),
)
PROFILES = (
    ("client-ssl-profile", "load_balance_client_ssl_profile",
     {"local_certificate_group": "local-cert-group", "forward_proxy_local_signing_ca": "local",
      "forward_proxy_intermediate_ca_group": "intermediate-ca-group",
      "backend_certificate_verify": "certificate-verify", "client_certificate_verify": "certificate-verify"}),
    ("real-server-ssl-profile", "load_balance_real_server_ssl_profile",
     {"local_cert": "local", "cert_verify": "certificate-verify"}),
)


@dataclass(frozen=True)
class Certificate:
    kind: str
    name: str
    expires: datetime
    bindings: tuple


def _name(value):
    if not isinstance(value, str) or not value.isprintable():
        raise ValueError("unverified object name")
    return value


def _targets(row, fields):
    return {(kind, _name(row[field])) for field, kind in fields.items() if row[field] != ""}


def _inventory(fetch):
    ends, links = {}, {}
    for kind, endpoint in CERTIFICATES.items():
        for name, row in fetch(endpoint).items():
            start, end = (certificate_date(row[field]) for field in ("validfrom", "validto"))
            if start > end:
                raise ValueError("reversed certificate validity")
            ends[kind, name] = end

    for kind, endpoint, fields in GROUPS:
        for name, row in fetch(endpoint).items():
            count = row["member_count"]
            if type(count) is not int or count < 0:
                raise ValueError("unverified member count")
            members = fetch(endpoint + "_child_group_member", pkey=name) if count else {}
            if len(members) != count:
                raise ValueError("incomplete group")
            links[kind, name] = set().union(*(_targets(member, fields) for member in members.values()))

    for kind, endpoint, fields in PROFILES:
        for name, row in fetch(endpoint).items():
            links[kind, name] = _targets(row, fields)

    for name, row in fetch("load_balance_virtual_server").items():
        links["virtual-server", name] = _targets(row, {"client_ssl_profile": "client-ssl-profile"})

    @cache
    def certificates(key):
        if key in ends:
            return {key}
        # A target can be absent from the account-visible inventory.
        return set().union(*(certificates(target) for target in links.get(key, ())))

    bindings = defaultdict(set)
    for source in links:
        for key in certificates(source):
            bindings[key].add(source)
    return tuple(Certificate(*key, expires, tuple(sorted(bindings[key]))) for key, expires in ends.items())


def read(address, pin, credential, identity):
    """Return parsed rows, or None when identity, access or completeness cannot be proved."""
    if credential.kind != "password":
        return None
    expires = time.monotonic() + 35
    try:
        # Import here because the SSH snapshot validator registers checks at module import time.
        from .fortiadc_audit import check_identity

        with Management(address, 443, pin).login(credential.login, credential.use()) as session:
            info = session.read("platform/info", vdom="global")
            line = "Version: " + info["firmwareVersion"] + "\n"
            if check_identity(line.encode("utf-8")) != identity:
                return None

            def fetch(endpoint, **parameters):
                if time.monotonic() >= expires:
                    raise RequestError("timeout")
                rows = session.read(endpoint, vdom="global", **parameters)
                if (not isinstance(rows, list) or len(rows) > 4096
                        or not all(isinstance(row, dict) for row in rows)):
                    raise ValueError("unverified table")
                indexed = {_name(row["mkey"]): row for row in rows}
                if len(indexed) != len(rows):
                    raise ValueError("duplicate table row")
                return indexed

            return _inventory(fetch)
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
