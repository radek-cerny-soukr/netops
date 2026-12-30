"""Cisco IOS, IOS XE and NX-OS in the transport of the Helper engine: exec options, stderr, refusals and identity.

The shared order of a read is in the engine of the role, which hands over what a function needs of it; `platform` is the
catalogue name and `holder` or `scope` the read scope of the call."""

from __future__ import annotations

import re

# The platforms that take the output of the fixed configuration capture as a stream, and those whose stderr carries
# CLI refusals.
CAPTURE_PLATFORMS = frozenset({"cisco_ios", "cisco_xe", "cisco_nxos"})
STDERR_PLATFORMS = frozenset({"cisco_ios", "cisco_xe", "cisco_nxos"})

_CISCO_AUTOCOMMAND_REFUSAL = re.compile(
    r'(?m)^[ \t]*Line has invalid autocommand "[^"\r\n]*"[ \t]*\r?$'
)


def trace_output(platform: str, command: str, stream_options: dict) -> bytearray | None:
    """The buffer that keeps the output of an NX-OS traceroute, None for another command."""
    if platform == "cisco_nxos" and command.startswith(("traceroute ", "traceroute6 ")):
        # The SSH runner feeds bounded output before it stops a timed-out process.
        output = bytearray()
        stream_options["stdout_consumer"] = output.extend
        return output
    return None


def exec_options(platform: str, scope: dict, stream_options: dict) -> None:
    if (scope.get("ios_security_read") or scope.get("ios_management") or scope.get("ios_empty_allowed")
            or platform == "cisco_ios" and (scope.get("xe_detail") or scope.get("xe_log_history"))):
        # Keep device-channel stderr so a failed read cannot become an empty success.
        stream_options["suppress_login_banner"] = True
        if platform == "cisco_xe" and scope.get("ios_security_read"):
            # IOL XE can acknowledge a successful read and then close the SSH connection.
            stream_options["separate_client_log"] = True


def banner_stderr(platform: str, refusals: str) -> bool | None:
    """Whether the stderr of NX-OS is unexpected, None for a platform whose lines are checked."""
    if platform == "cisco_nxos":
        # A successful NX-OS exec can carry any configured login banner on stderr.
        return bool(refusals)
    return None


def expected_stderr(platform: str, command: str, holder: dict, result, text: str, stderr: str, notices: frozenset,
                    *, address: str, port: int, license_text: re.Pattern,
                    not_configured: bool = False) -> tuple[str, frozenset]:
    """The stderr without the IOSv license greeting, and the notices that a successful read may print there.

    `not_configured` marks a read whose reply can state that its function is not configured."""
    if (holder.get("ios_qos_nat_vpn") or holder.get("ios_management") or holder.get("xe_detail")
            or not_configured) and result.rc == 0:
        # IOSv writes its license greeting to stderr. IOL XE can emit a
        # client disconnect notice after sending a successful exit status.
        identity = holder.get("product_identity", {})
        if platform == "cisco_ios" and identity.get("model") == "IOSv":
            stderr = license_text.sub("", stderr, count=1)
        if platform == "cisco_xe":
            notices = notices | {f"Connection to {address} closed by remote host."}
    # IOL-L2 closes a successful empty EtherChannel/LACP exec after two CRLFs.
    # Require successful execution with the measured empty framing.
    xe_empty_channel = (
        platform == "cisco_xe" and result.rc == 0 and result.stdout == b"\r\n\r\n"
        and (command == "show lacp internal" or re.fullmatch(r"show etherchannel [0-9]{1,3} detail", command))
    )
    if result.rc == 0 and platform == "cisco_xe" and (
        xe_empty_channel or (holder.get("xe_detail") and not text.strip())
        or command in {"show aaa servers", "show tacacs"}
    ):
        notices = notices | {f"Connection to {address} closed by remote host."}
    xe_empty_table = command in {
        "show lacp neighbor", "show standby brief", "show spanning-tree root", "show ntp associations",
    } and not text.strip()
    if platform == "cisco_xe" and result.rc == 0 and (
            holder.get("ios_security_read") or xe_empty_table or not_configured):
        # IOL XE can also deliver the close notice on the command channel after
        # sending exit status 0. Accept only a notice naming this SSH endpoint.
        notices = notices | {
            f"Connection to {address} closed by remote host.",
            f"Connection to {address} port {port} closed by remote host.",
        }
    return stderr, notices


def unexpected_stderr(platform: str, command: str, holder: dict, *, result, text: str, notices: frozenset,
                      known_host_added: re.Pattern, address: str, port: int, license_text: re.Pattern,
                      not_configured: bool = False) -> bool:
    """Whether the stderr of a read of any platform holds more than the notices that this read may print there."""
    stderr = result.stderr.decode("utf-8", "replace").replace("\r\n", "\n")
    blank_only = not stderr.strip()
    stderr, notices = expected_stderr(platform, command, holder, result, text, stderr, notices, address=address,
                                      port=port, license_text=license_text, not_configured=not_configured)
    return blank_only or any(line and line not in notices and not known_host_added.fullmatch(line)
                             for line in map(str.strip, stderr.split("\n")))


def prompt_read(auth, platform: str, command: str, stdout_consumer, *, probe):
    """A probe of IOS or IOS XE at the prompt through `probe`, None for another platform or a streamed read."""
    if platform in ("cisco_ios", "cisco_xe") and stdout_consumer is None:
        return (probe(auth, command) if platform == "cisco_ios"
                else probe(auth, command, platform=platform))
    return None


def cli_refused(platform: str, output: str, command: str | None) -> bool:
    return (platform == "cisco_nxos" and command is not None
            and command.startswith("show radius-server statistics ")
            and output.strip() == "RADIUS server not found")


def keep_identity(platform: str, holder: dict | None, identity: dict) -> None:
    if platform in {"cisco_nxos", "cisco_ios", "cisco_xe"} and holder is not None:
        holder["product_identity"] = identity


def log_clock(holder: dict | None, *, clock) -> None:
    """Keep the device time in front of a log history read; `clock()` reads it."""
    if holder is not None and holder.get("xe_log_history"):
        holder["xe_log_clock"] = clock()


def require_log_clock(platform: str, query: str, auth) -> None:
    from .query_catalog.cisco import XE_LOG_HISTORY

    if platform in {"cisco_ios", "cisco_xe"} and query == XE_LOG_HISTORY:
        auth.require_ssh_query(platform, "clock")


def validate_stream(platform, command, consumer, captured, *, streams, capture_consumer):
    """The fixed IOS capture needs its exact receiver even when it is callable."""
    if consumer is not None and (not (captured or streams(platform)) or not callable(consumer)
                                 or captured and not capture_consumer(command, consumer, platform)):
        raise ValueError('streaming is supported only for FortiOS, FortiADC and Extreme Switch Engine (EXOS) exec reads '
                         'and the fixed Cisco IOS configuration capture')
