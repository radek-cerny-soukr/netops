from datetime import datetime, timedelta, timezone
import errno
import hashlib
import os
import ipaddress
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from .files import STATE, UIDS, read_private, sync_directory, write_private
from . import state_seal
from .state_key import CA_KEY_PURPOSE, StateKeyError, key as state_key

DIRECTORY = STATE / "gateway"
CA_LIFETIME = timedelta(days=730)
CA_WARNING = timedelta(days=30)
CA_HEALTH = timedelta(days=14)
ROTATE_HINT = "stop the instance, run `docker compose run --rm netops ca rotate`, export the new CA and update every client"
# Operating errors of a read that say nothing about the file read: descriptor or memory exhaustion, an I/O error.
TRANSIENT_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE, errno.EIO, errno.ENOMEM, errno.ENOBUFS, errno.EAGAIN, errno.EINTR})

def transient(error):
    """True for an operating error (EMFILE, ENFILE, EIO and the like) after which a later check can succeed."""
    return isinstance(error, OSError) and error.errno in TRANSIENT_ERRNOS

def describe(error):
    """errno name and text of an OSError, for example `EMFILE: Too many open files`."""
    name = errno.errorcode.get(error.errno, "errno " + str(error.errno))
    return name + ": " + os.strerror(error.errno)

def names(name):
    try:
        address = ipaddress.ip_address(name)
        return x509.IPAddress(address), x509.IPAddress(ipaddress.ip_network(str(address) + ("/32" if address.version == 4 else "/128")))
    except ValueError:
        normalized = name.encode("idna").decode("ascii").lower()
        if not normalized or len(normalized) > 253 or any(not item or len(item) > 63 or item.startswith("-") or item.endswith("-") or not all(char.isalnum() or char == "-" for char in item) for item in normalized.split(".")):
            raise ValueError("Invalid certificate DNS name")
        return x509.DNSName(normalized), x509.DNSName(normalized)

def server_name(name):
    san, constraint = names(name)
    if not isinstance(san, x509.DNSName):
        raise ValueError("NETOPS_SERVER_NAME must be a DNS name; constrained IP certificates are unsupported by the required MCP clients. Configure client DNS or a hosts entry")
    return san, constraint

def private_bytes(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

def write_ca_key(key, replace=False):
    """Store the CA private key encrypted with the gateway key derived from the state key outside the volume."""
    sealed = state_seal.seal(private_bytes(key), state_key("gateway"), CA_KEY_PURPOSE)
    write_private(DIRECTORY / "ca.key", sealed, UIDS["gateway"], replace=replace)

def ca_key(directory=None):
    raw = read_private((directory or DIRECTORY) / "ca.key", owner=UIDS["gateway"])
    if state_seal.is_sealed(raw):
        raw = state_seal.unseal(raw, state_key("gateway"), CA_KEY_PURPOSE)
    return serialization.load_pem_private_key(raw, password=None)

def create_ca(name, replace=False):
    _, constraint = server_name(name)
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    identity = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NetOps instance CA")])
    certificate = (x509.CertificateBuilder().subject_name(identity).issuer_name(identity).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + CA_LIFETIME).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).add_extension(x509.NameConstraints(permitted_subtrees=[constraint], excluded_subtrees=[x509.IPAddress(ipaddress.ip_network("0.0.0.0/0")), x509.IPAddress(ipaddress.ip_network("::/0"))]), critical=True).add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False).sign(key, hashes.SHA256()))
    write_ca_key(key, replace=replace)
    write_private(DIRECTORY / "ca.pem", certificate.public_bytes(serialization.Encoding.PEM), UIDS["gateway"], replace=replace)

def renewal_inputs(name, force=False, *, directory=None):
    directory = directory or DIRECTORY
    san, _ = server_name(name)
    if not force:
        try:
            leaf_data = read_private(directory / "server.pem", owner=UIDS["gateway"])
        except FileNotFoundError:
            leaf_data = None
        if leaf_data is not None:
            certificate = x509.load_pem_x509_certificate(leaf_data)
            remaining = certificate.not_valid_after_utc - datetime.now(timezone.utc)
            if remaining > timedelta(days=2):
                return None
    ca = instance_ca(directory)
    key = ca_key(directory)
    try:
        leaf_key = serialization.load_pem_private_key(read_private(directory / "server.key", owner=UIDS["gateway"]), password=None)
    except FileNotFoundError:
        leaf_key = None
    now = datetime.now(timezone.utc)
    if ca.not_valid_after_utc <= now + timedelta(days=7):
        raise ValueError("Instance CA expires within 7 days and cannot renew the server certificate; " + ROTATE_HINT)
    return san, ca, key, leaf_key, now

def renew(name, force=False, *, directory=None):
    directory = directory or DIRECTORY
    inputs = renewal_inputs(name, force=force, directory=directory)
    if inputs is None:
        return False
    san, ca, key, leaf_key, now = inputs
    path = directory / "server.pem"
    key_path = directory / "server.key"
    missing_key = leaf_key is None
    if missing_key:
        leaf_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)] if len(name) <= 64 else [])
    leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject).public_key(leaf_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=7)).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).add_extension(x509.SubjectAlternativeName([san]), critical=not subject).add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False).add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True).sign(key, hashes.SHA256()))
    if missing_key:
        write_private(key_path, private_bytes(leaf_key), UIDS["gateway"])
    write_private(path, leaf.public_bytes(serialization.Encoding.PEM), UIDS["gateway"], replace=True)
    return True

def instance_ca(directory=None):
    directory = directory or DIRECTORY
    return x509.load_pem_x509_certificate(read_private(directory / "ca.pem", owner=UIDS["gateway"]))

def _public(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

def verify_pairs():
    try:
        ca = instance_ca()
        ca_private = ca_key()
        leaf = x509.load_pem_x509_certificate(read_private(DIRECTORY / "server.pem", owner=UIDS["gateway"]))
        leaf_key = serialization.load_pem_private_key(read_private(DIRECTORY / "server.key", owner=UIDS["gateway"]), password=None)
        consistent = (_public(ca_private) == ca.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                      and _public(leaf_key) == leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        if consistent:
            leaf.verify_directly_issued_by(ca)
    except StateKeyError:
        raise
    except state_seal.SealError as error:
        raise ValueError("Instance CA key cannot be opened: " + str(error)) from None
    except Exception:
        consistent = False
    if not consistent:
        raise ValueError("Instance CA or server certificate files are missing or do not match, for example after an interrupted CA rotation; " + ROTATE_HINT)

def ca_fingerprint(certificate=None):
    certificate = certificate or instance_ca()
    return hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()

def ca_remaining(now=None):
    return instance_ca().not_valid_after_utc - (now or datetime.now(timezone.utc))

def ca_notice(now=None):
    """Text about the instance CA and the time it remains valid. The time is None when an operating error
    (transient) prevented the read: the CA itself is then unknown, not missing, and needs no rotation."""
    try:
        certificate = instance_ca()
    except FileNotFoundError:
        return "Instance CA is missing; " + ROTATE_HINT + ".", timedelta(0)
    except OSError as error:
        if transient(error):
            return ("Instance CA could not be read now (" + describe(error) + "); this is an operating error of the "
                    "instance, not a CA problem: do not rotate the CA, the check is repeated."), None
        return "Instance CA is missing or unreadable; " + ROTATE_HINT + ".", timedelta(0)
    except Exception:
        return "Instance CA is missing or unreadable; " + ROTATE_HINT + ".", timedelta(0)
    remaining = certificate.not_valid_after_utc - (now or datetime.now(timezone.utc))
    if remaining <= timedelta(0):
        return "Instance CA expired on " + certificate.not_valid_after_utc.strftime("%Y-%m-%d") + "; " + ROTATE_HINT + ".", remaining
    text = "Instance CA valid until " + certificate.not_valid_after_utc.strftime("%Y-%m-%d") + " (" + str(remaining.days) + " days)."
    if remaining <= CA_WARNING:
        text += " Rotate it now: " + ROTATE_HINT + "."
    return text, remaining

def rotate_ca(name):
    server_name(name)
    retired = DIRECTORY / ("retired-ca-" + str(time.time_ns()))
    retired.mkdir(mode=0o700)
    for item in ("ca.pem", "ca.key", "server.pem", "server.key"):
        source = DIRECTORY / item
        if source.exists():
            write_private(retired / item, read_private(source, owner=UIDS["gateway"]), UIDS["gateway"])
    sync_directory(retired)
    sync_directory(DIRECTORY)
    (DIRECTORY / "server.key").unlink(missing_ok=True)
    sync_directory(DIRECTORY)
    create_ca(name, replace=True)
    renew(name, force=True)
    certificate = instance_ca()
    return ca_fingerprint(certificate), certificate.not_valid_after_utc, retired.name
