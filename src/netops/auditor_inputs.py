import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid
from .files import UIDS, read_private, write_private
from .diagnostics import OPERATION_SUFFIX

SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
COMMANDS = ("import-snapshot", "import-policy")
POLICY_PLATFORMS = (
    "fortios", "fortiadc", "exos", "cisco-ios", "cisco-nxos", "arista-eos", "juniper-junos", "fabric_engine", "linux",
    "ruckus", "fortiswitch",
)


class ImportRefused(ValueError):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ImportRefused("Invalid Auditor import arguments")


def _arguments(arguments):
    kind = arguments[0]
    parser = _Parser(prog="netops auditor " + kind)
    parser.add_argument("--name", required=True)
    if kind == "import-policy":
        from netops_core.platforms import AUDITOR_IDS
        # The former rule-engine catalogue key stays accepted as an input alias of the public Auditor ID.
        parser.add_argument("--platform", required=True, type=lambda value: AUDITOR_IDS.get(value, value),
                            choices=POLICY_PLATFORMS)
    else:
        parser.add_argument("--platform", choices=("linux", "ruckus"))
    return parser.parse_args(arguments[1:])


def help_text():
    return ("NetOps operator imports:\n"
            "  import-snapshot --name NAME [--platform linux|ruckus] < snapshot.cfg\n"
            "  import-policy --name NAME --platform %s < policy.json\n"
            "Imports are private and create-only; use a new name to change an input.\n" % "|".join(POLICY_PLATFORMS))


def _private_directory(descriptor):
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != UIDS["auditor"] or stat.S_IMODE(info.st_mode) != 0o700:
        raise ImportRefused("Auditor input directories require the isolated owner and mode 0700")


def _inputs(directory):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open(directory, flags)
    try:
        _private_directory(parent)
        try:
            os.mkdir("inputs", mode=0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
        descriptor = os.open("inputs", flags, dir_fd=parent)
        try:
            _private_directory(descriptor)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor
    finally:
        os.close(parent)


def _new_name(descriptor, name):
    try:
        os.stat(name, dir_fd=descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ImportRefused("Auditor input already exists; use a new name")


def _linux(platform, text):
    """A Linux snapshot is stored redacted like a collected one, also when --platform is omitted."""
    if platform is not None:
        return platform == "linux"
    from netops_auditor.plugin_host import lx_layer
    return text.split("\n", 1)[0].rstrip("\r") == lx_layer("audit.l1_linux").MAGIC


def _publish_snapshot_disclosure(descriptor, snapshot_name):
    from netops_auditor.store import DEFAULT_DISCLOSURE

    name = snapshot_name + ".disclosure.json"
    data = (json.dumps({"disclosure_at_capture": DEFAULT_DISCLOSURE}) + "\n").encode("utf-8")
    try:
        write_private(name, data, dir_fd=descriptor)
    except FileExistsError:
        # A retry after interruption can reuse the metadata published before the snapshot.
        if read_private(name, maximum=len(data), owner=UIDS["auditor"], dir_fd=descriptor) != data:
            raise ImportRefused("Auditor snapshot disclosure metadata differs; use a new name") from None


def _publish(directory, arguments, stream):
    if os.geteuid() != UIDS["auditor"] or os.getegid() != UIDS["auditor"]:
        raise ImportRefused("Auditor imports require the isolated Auditor UID and GID")
    options = _arguments(arguments)
    if SAFE_NAME.fullmatch(options.name) is None:
        raise ImportRefused("Invalid Auditor input name")
    policy = arguments[0] == "import-policy"
    if policy:
        from netops_auditor.management import MAX_POLICY_BYTES
        limit = MAX_POLICY_BYTES
    else:
        from netops_auditor.collect import MAX_SNAPSHOT_BYTES
        limit = MAX_SNAPSHOT_BYTES
    name = options.name + (".policy.json" if policy else ".conf")
    descriptor = _inputs(directory)
    temporary = None
    opened = None
    published = False
    try:
        _new_name(descriptor, name)
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ImportRefused("Auditor input exceeds its supported byte limit")
        try:
            text = data.decode("utf-8")
        except UnicodeError:
            raise ImportRefused("Auditor input must be valid UTF-8") from None
        if not policy and options.platform is None:
            # Inspect the text without changing the bytes published for file collection.
            from netops_core.registry import snapshot_parser
            text = snapshot_parser("fortios", "without_utf8_bom")(text)
        if not policy and options.platform == "ruckus":
            from netops_auditor.plugin_host import ru_layer
            l1_ruckus = ru_layer("audit.l1_ruckus")
            try:
                data = l1_ruckus.parse(text).text().encode("utf-8")
            except l1_ruckus.ParseError:
                raise ImportRefused("Invalid Ruckus audit snapshot") from None
        elif not policy and _linux(options.platform, text):
            from netops_auditor.plugin_host import lx_layer
            l1_linux = lx_layer("audit.l1_linux")
            try:
                data = l1_linux.canonical(text).encode("utf-8")
            except l1_linux.ParseError:
                raise ImportRefused("Invalid Linux audit snapshot") from None
            if len(data) > limit:
                raise ImportRefused("Auditor input exceeds its supported byte limit")
        candidate = ".import-" + uuid.uuid4().hex
        opened = os.open(candidate, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=descriptor)
        temporary = candidate
        os.fchmod(opened, 0o600)
        remaining = memoryview(data)
        while remaining:
            count = os.write(opened, remaining)
            if count <= 0:
                raise OSError("No input write progress")
            remaining = remaining[count:]
        os.fsync(opened)
        if policy:
            from netops_auditor.management import RULES, load_audit_policy
            try:
                load_audit_policy("/proc/self/fd/" + str(opened), options.platform)
            except (ValueError, UnicodeError):
                if options.platform == "fortios" and not RULES["fortios"]:
                    raise ImportRefused("Auditor catalog fortios is unavailable") from None
                raise ImportRefused("Invalid Auditor management policy") from None
        else:
            _publish_snapshot_disclosure(descriptor, name)
        try:
            os.link(temporary, name, src_dir_fd=descriptor, dst_dir_fd=descriptor, follow_symlinks=False)
        except FileExistsError:
            raise ImportRefused("Auditor input already exists; use a new name") from None
        published = True
        os.unlink(temporary, dir_fd=descriptor)
        temporary = None
        os.fsync(descriptor)
        current = os.stat(Path(directory) / "inputs", follow_symlinks=False)
        pinned = os.fstat(descriptor)
        if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (pinned.st_dev, pinned.st_ino):
            raise ImportRefused("Auditor input publication is uncertain; its private directory changed")
        return str(Path(directory) / "inputs" / name)
    except OSError:
        if published:
            raise ImportRefused("Auditor input publication is uncertain; inspect its private destination before retrying") from None
        raise ImportRefused("Auditor input could not be stored privately") from None
    finally:
        try:
            if opened is not None:
                os.close(opened)
        finally:
            try:
                if temporary is not None:
                    try:
                        os.unlink(temporary, dir_fd=descriptor)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(descriptor)


def main(directory, arguments, stream=None):
    try:
        path = _publish(directory, arguments, sys.stdin.buffer if stream is None else stream)
    except ImportRefused as error:
        sys.stderr.write("netops: " + str(error) + OPERATION_SUFFIX)
        return 2
    except (OSError, ValueError):
        sys.stderr.write("netops: Auditor input import failed; inspect its private destination before retrying" + OPERATION_SUFFIX)
        return 2
    print(path)
    return 0
