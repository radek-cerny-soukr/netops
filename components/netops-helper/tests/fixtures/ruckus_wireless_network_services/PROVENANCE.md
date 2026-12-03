# Ruckus Unleashed wireless network services fixtures

Device: R610 on Ruckus Unleashed 200.15.6.212.27 (single master AP), read-only `show` commands only,
captured 2026-11-19 by verification over the PTY (`ssh -tt`, `enable`), CR removed, trailing prompt
removed, first line is the device echo of the command (as the Helper `_pty_body` keeps it).

- `show_l2acl_all.out`, `show_aaa_all.out`: real output (ACL with stations, AAA Local + Guest).
- `show_mgmt_acl_all.out`, `show_dhcp_all.out`, `show_static_route_all.out`, `show_l3acl_all.out`: real output of an
  unconfigured object type (heading only; `show l3acl all` prints nothing).
- `show_l3acl_bare_unrecognized.out`: real answer of the bare `show l3acl` (not a command; `show l3acl all` is).
- `show_config.out`: real `show config` (full tree). DERIVED: every value of a label naming a pass/secret/psk/key/
  community/token/phrase was replaced by `FAKE-SECRET-NN` before anything was stored (the real values never left
  the device session); `Dynamic PSK`/`Bypass Apple CNA Feature` states kept or set to `Disabled`.
- All files passed through `tests/support/anonymize_fixture.py` (`--check` clean): MACs -> 00:00:5e:00:53:NN, IPv4 ->
  RFC 5737, serial/SSID/names replaced; system name and WLAN names replaced by `site01`/`host01`/`ssidNN`.

- wireless network services r2 further anonymized AP `Device Name`, `Description`, `Location` and WLAN names/descriptions/group member
  references with `ap01`, `ap-description01`, `site-location01` and the existing `ssidNN` placeholders. The regression
  scans these labels, the AP block and WLAN group references. Empty optional geographic fields remain empty.
- `vendor_aaa.out`, `vendor_dhcp.out`, `vendor_wlan.out`: derived from the RUCKUS Unleashed 200.15 CLI Reference Guide,
  [show aaa all](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/showaaaallGUID-3FA31A9E-186C-4259-AACE-B7E4822D9A371en-US),
  [show dhcp all](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/showdhcpallGUID-F9790167-DDA0-43E0-9388-04AE179B4B1F1en-US) and
  [Show WLAN Commands](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/ShowWLANCommandsGUID-5D759EE9-12C7-4AA0-B44A-86F4C866C9201en-US). Example names and addresses are placeholders and secret values are synthetic. The WLAN fixture
  keeps only the fields needed for the regression. Tests derive enabled relay, assigned ACL and a second DHCP address
  by editing the applicable field.
- `vendor_l3_acl.out`: derived from the RUCKUS Unleashed 200.15 CLI Reference Guide, [show l3acl all](https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/showl3aclallGUID-17A619D7-393E-471E-BF99-E90FEA868E181en-US),
  using the same tree and ordered rule fields, with placeholder names and the privileged `show l3acl all` echo.
  The guide illustrates the tree with `show` from an L3 ACL context.
- `vendor_mgmt_acl.out`, `vendor_static_route.out`: derived from the
  RUCKUS Unleashed 200.6 CLI Reference Guide, pp. 44–45 (RUCKUS documentation PDF
  `unleashed-200.6-cli-guide-rev-a_20180607-1`).
  Names and addresses are placeholders. The management ACL fixture preserves one range and one single-address record.
