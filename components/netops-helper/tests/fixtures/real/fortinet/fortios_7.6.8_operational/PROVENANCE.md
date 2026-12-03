# FortiOS operational reads

The following captures came from a FortiGate 60F running FortiOS 7.6.8 build 3744
using a read-only SSH account on 2026-12-01. CLI framing was removed. The
anonymizer replaced addresses. The fixtures use neutral names for accounts,
certificate objects and LLDP text fields. Unused certificate field values were
withheld.

| Fixture | Command |
|---|---|
| `admin.txt` | `get system admin list` |
| `banned_ip.txt` | `diagnose user banned-ip list` |
| `certs.txt` | `get vpn certificate local details` |
| `flash.txt` | `diagnose sys flash list` |
| `lldp.txt` | `diagnose lldp rx neighbor details` |

The following fixtures are anonymized extracts of Fortinet's examples.

| Fixture | Original output source |
|---|---|
| `banned_ip_documented.txt` | [FortiOS 7.6.6 banned IP persistence](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/254736/configuring-the-persistency-for-a-banned-ip-list) |
| `bgp_prefix4_documented.txt` | [Fortinet BGP path and SD-WAN example](https://community.fortinet.com/fortigate-3/technical-tip-configuring-sd-wan-traffic-steering-with-bgp-learned-routes-229549) |
| `bgp_prefix6_documented.txt` | [FortiOS 8.0.0 graceful BGP shutdown](https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/86434) |
| `dns_proxy_documented.txt` | [Fortinet DNS proxy runtime example](https://community.fortinet.com/fortigate-3/technical-tip-how-to-interpret-the-output-from-diagnose-test-application-dnsproxy-3-226179), upstream sections with addresses mapped to documentation ranges |
| `transceivers_documented.txt` | [Fortinet SFP power example](https://community.fortinet.com/fortigate-3/technical-tip-how-to-check-sfp-transceiver-module-serial-number-and-power-96380), selected ports with anonymized module identity |


## Administrative operational reads

The files ending in `_live.txt` capture the 7.6.8 build 3744 administrative CLI
in one read-only SSH session. Revision accounts are replaced with the synthetic label `operator`. Firmware
versions and comments are replaced. DNS addresses are documentation addresses. DNS diagnostics
beyond the server and worker records and the interface line were omitted.
The fgtlogd excerpt ends at the header for unrelated REST metadata. The
support contract excerpt keeps the FMWR contract date and a synthetic
firmware version. The original CLI reply is withheld, including account IDs,
email addresses and device serials. The SD-WAN
reply reported that its daemon was not running.

`wtp_empty_documented.txt` reproduces the empty format from the
[Fortinet wireless controller article](https://community.fortinet.com/fortigate-3/troubleshooting-tip-fortiap-go-offline-when-the-fortios-cw_acd-process-becomes-stuck-at-99-cpu-usage-211632).
The administrative session also returned a successful WTP read without managed APs.

`fortilink_dom_documented.txt` combines the managed-switch envelope from
[Fortinet's FortiLink module article](https://community.fortinet.com/fortigate-3/technical-tip-how-to-get-details-of-a-transceiver-connected-in-a-managed-fortiswitch-from-the-fortigate-cli-185071)
with the DMI field layout from the
[FortiSwitch CLI example](https://docs.fortinet.com/document/fortiswitch/6.4.3/administration-guide/861224/physical-port-settings).
The switch identifier and port are synthetic. The FortiGate CLI reference
documents the
[managed module status command](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/218433386/diagnose-switch-controller).
The combined fixture is derived. A hardware capture is pending.

`fortilink_poe_temperature_documented.txt` is a reduced example from
[Fortinet's FortiLink PoE article](https://community.fortinet.com/fortigate-3/technical-tip-how-to-collect-status-of-poe-ports-on-a-managed-fortiswitch-from-fortigate-cli-227377)
with a synthetic switch identifier. The temperature concerns the PoE unit.


`wtp_populated_documented.txt` reduces the controller example from the
[Fortinet FortiAP configuration guide](https://community.fortinet.com/fortigate-3/technical-guide-fortigate-wireless-controller-to-fortiap-configuration-push-issues-and-solutions-208964).
The AP identifier is synthetic.

`station_signal_documented.txt` is a reduced and anonymized version of the
targeted station excerpt in the
[FortiAP 8.0.0 application monitoring documentation](https://docs.fortinet.com/document/fortiap/8.0.0/fortiwifi-and-fortiap-configuration-guide/34671/monitoring-application-usage-for-clients-connected-to-bridge-mode-ssids).
Only the station observation fields have been kept.


`bgp_prefix6_linklocal_derived.txt` combines the per-prefix layout of
`bgp_prefix6_documented.txt` with the adjacent global and link-local
next-hop notation shown in the [FortiOS IPv6 BGP guide](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/206615/basic-ipv6-bgp-example).
The combined per-prefix layout is a derived parser fixture.

`wan_health_documented.txt` uses the alive and dead member shapes from the
[FortiOS 7.6.7 SD-WAN CLI examples](https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/818746/sd-wan-related-diagnose-commands).
Health-check and interface names are synthetic.
