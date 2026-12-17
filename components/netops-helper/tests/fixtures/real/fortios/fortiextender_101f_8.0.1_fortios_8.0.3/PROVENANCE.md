# FortiExtender 101F through FortiOS 8.0.3

Real CLI output read on 2026-12-10 from the primary of a FortiGate-80F HA pair with FortiOS 8.0.3 build0253 (GA.F)
over one SSH session. Two FortiExtender 101F (model code `E11F`) with firmware `FXTE11F-v8.0.1-build058` and an
EM06E modem were connected as WAN extensions. Only read commands were run.

| File | Command |
| --- | --- |
| `sys-info-unit1.out`, `sys-info-unit2.out` | `get extender sys-info <serial>` |
| `sys-info-no-session.out` | `get extender sys-info <serial>` for a serial number without a FortiGate session |
| `modem-status-unit1-modem1.out`, `modem-status-unit2-modem1.out` | `get extender modem-status <serial> 1` |
| `modem-status-modem2-single-modem.out` | `get extender modem-status <serial> 2` |
| `modem-status-serial-only.out` | `get extender modem-status <serial>` |
| `modem-status-no-session.out` | `get extender modem-status <serial> 1` for a serial number without a FortiGate session |

The CLI help (`?`) of FortiOS 8.0.3 lists `<sn>` for `get extender sys-info` and `<sn>` followed by `[1|2]`
(FortiExtender modem ID) for `get extender modem-status`. Syntax sources:
[FortiOS 7.2.3 CLI Reference: extender sys-info](https://docs.fortinet.com/document/fortigate/7.2.3/cli-reference/673620)
and the modem ID example of the
[FortiOS 8.0.0 Administration Guide: Adding a FortiExtender](https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/78353/adding-a-fortiextender).

Anonymisation: `tests/support/anonymize_fixture.py` mapped the MAC addresses to the RFC 7042 documentation range and
the IPv4 addresses to RFC 5737 documentation networks. The IMSI, IMEI and ICCID values were replaced with synthetic
digits of the same length and the data plan name with `dataplan-01`. The serial numbers appear only in the commands
and are not part of the output; the tests use synthetic serial numbers of the same model code.

## Derived extender list

`extender-list.out` reconstructs the two 101F units identified with `show extension-controller extender`
during the FortiOS 8.0.3 read. Only masked serial numbers were recorded for this command.
The structure follows the [FortiOS 8.0.0 CLI reference](https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/278860181/config-extension-controller-extender).
The entry names, interface, password markers and serial suffixes are synthetic. The serial numbers
match those used for the firmware captures. Empty, malformed and cut replies are derived in the tests.
