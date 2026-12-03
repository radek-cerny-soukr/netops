# ExtremeXOS taxonomy fixture provenance

The operator-intent rule fixtures are copies or projections of prior anonymized captures.
Trailing terminal padding is removed.

- `exos.mgmt.unsaved-configuration` uses `vm-dirty.out` and `vm-switch.out` from the Helper's
  `tests/fixtures/real/exos/switch-config-20261118`. The switch projection omits the firmware
  fields. The negative `.conf` fixture supplies the selected filename from `show switch`.
  The test supplies an empty comparison reply based on the recorded EXOS-VM run of
  `show configuration difference primary context 0` with matching configurations. Its exit
  status was zero and stdout was empty. This also shows that saved-file headers and timestamps
  did not create an unconditional diff on that build. A physical X440-G2 later returned the
  same empty success reply through an EXOS read-only account.
  The incomplete case cuts the captured difference before its first hunk. The rc-zero errors
  on stderr are derived transport replays.
  [Original Helper provenance](../../../../netops-helper/tests/fixtures/real/exos/switch-config-20261118/PROVENANCE.md)
- `exos.ports.poe-admin-state` uses `x435__52-ip-detail-dis.out` and
  `x435__25-ip-info-detail-pre.out` from the Admin's `tests/fixtures/exos_port_poe`.
  Those captures and the X440-G2 `x440__25-ip-info-detail-pre.out` end in `Detection`.
  The indented replay adds spaces to the field lines. The incomplete case cuts the
  disabled answer before `Detection`. The [X440-G2 read-only replay](x440-read-only/PROVENANCE.md)
  also captures an enabled port that Auditor measured directly.
- `exos.l2.lag-membership` uses the Admin's `tests/fixtures/exos_switch_aggregation`
  `x440-sharing-one__config.out` and `x440-sharing-two__config.out`. Tests combine those VLAN
  module readbacks with the running export from `test_multiplatform_collect.py`.
  The incomplete case ends at the VLAN module heading. The Admin's
  `tests/fixtures/exos_default_http/*__module-order.txt` captures the immediate
  `vlan` → `mcmgr` order on the EXOS-VM, X435 and X440-G2 builds listed in the
  [channel notes](../../../docs/channels.md).

`cfgmgr-detail.conf` keeps the module header and CLI idle-timer lines from
`show configuration detail cfgmgr`. X435-8P-4S, X440G2-12p-10G4 and
EXOS-VM all returned these lines on the releases listed in the [channel notes](../../../docs/channels.md).
The normal configuration captures omit the timer lines. The replay with
`disable cli idle-timeout` is derived for the negative case.

Each triple under `../rules/exos.<area>.<check>/` is derived. The inputs
retain module headers and command tokens, with deliberate order changes
to exercise overrides. The `not-evaluated.conf` cases omit the relevant
decisive command or auxiliary evidence. The test supplies only the
applicable intent and explicit visibility evidence. Addresses are RFC 5737
examples, names and port lists are illustrative, and secret values are
synthetic `SECRET-DATA` placeholders.

| Rules | Primary syntax source and derivation |
| --- | --- |
| `mgmt.http-enabled` | Switch Engine 33.7.1 HTTP. Explicit enable, disable override and a configuration with only HTTPS. |
| `mgmt.idle-timeout` | EXOS 32.6.3 idle timer and EXOS 22.5 legacy form. Legacy and current forms with synthetic limits. |
| `mgmt.lockout` | EXOS 32.1 lockout and EXOS 31.7.3 policy readback. Global and per-user commands in both orders. |
| `mgmt.access-acl` | EXOS 33.6.1 SSH2 profiles and EXOS 31.4 sample policies. Synthetic policy names and ordered source entries. |
| `aaa.external-login` | EXOS 32.1 RADIUS and EXOS 32.6.3 TACACS+. Secondary-only management server and explicit activation states. |
| `snmp.v1v2c-community`, `snmp.v3-auth-priv` | EXOS 32.1 access, EXOS 32.4 USM, Switch Engine 32.1 groups, EXOS 30.2 VACM. Both community forms and a synthetic USM group with two security levels. |
| `time.ntp-auth` | Switch Engine 32.7.1 NTP authentication and EXOS 32.2 server/peer. Source with no key, matching trusted key, and absent key material. |
| `logging.syslog-level` | EXOS 32.6.3 target filter and the existing `../exos_clean.conf`. An explicit VR, `only`, and a filter whose contents are unavailable. |
| `services.edge-discovery` | EXOS 32.2 LLDP and EXOS 32.1 EDP. Global defaults and overrides represented by explicit port commands. |
| `l2.bpdu-guard` | EXOS 32.6.3 STPD membership and Switch Engine 32.2 BPDU Restrict. Synthetic VLAN and domain with a narrower disable override. |
| `l2.default-vlan`, `ports.unused-up` | EXOS 32.4 VLAN membership and the existing native-port fixture. Replace untagged membership with tagged, and set or clear administrative port state. |
| `l2.dhcp-snooping` | EXOS 32.3 DHCP snooping. Synthetic client and trusted ports with an explicit narrower violation-action override. |
| `l2.storm-control` | Switch Engine 33.7.1 flooded traffic limits. A finite broadcast limit, `no-limit` override and a multicast-only row. |

Source URLs are listed in the [vendor references](../../../docs/exos.md#vendor-references).

The archived, already redacted EXOS configuration and NTP command
captures are reused from Helper fixtures. They retain their original
scope and provenance. The refusal replay uses the existing one-line
diagnostic on the SSH transport boundary.
