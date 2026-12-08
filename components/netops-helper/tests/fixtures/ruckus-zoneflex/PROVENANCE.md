ZoneFlex 7055, Solo 104.0.0.0.1347

## security-live.json

`get encryption wlan1` and `get pmf wlan1` of the ZoneFlex 7055 (Solo 104.0.0.0.1347), captured on
December 6, 2026 UTC from the lab AP over SSH (`super`, one CLI session per read). The AP's own interactive
`set encryption wlan1` wizard configured the unused test WLAN `wlan1` (state down during the whole capture)
one shape at a time:

- `wpa2-psk`: WPA2, PSK, AES-CCMP with a synthetic passphrase;
- `wpa2-eap`: WPA2, 802.1X EAP, AES-CCMP with RADIUS authentication and accounting server 192.0.2.137
  (ports 1812 and 1813) and synthetic shared secrets;
- `wep`: WEP key 1, 128-bit HEX, synthetic key.

The capture client replaced the synthetic values before they left the capture host. In the fixture, each
value is `[REDACTED]`. The SSID and the NAS-ID were the same lab name, and the shared anonymizer
(`tests/support/anonymize_fixture.py`, run in-process so the `\r` of the prompt survives) replaced both
with `ssid01`. The frames keep the command echo, the blank lines, the `OK` seal and the prompt
`\r\x1b[Jrkscli: ` as the AP sent them, with line endings normalized to LF.

Not offered by this firmware (wizard menus): WPA3/SAE and WPA2/WPA3 mixed (protocol choices are only WPA,
WPA2 and AUTO), a DHCP server (`set dhcp` offers only option 82 and station info) and VLAN pooling (only
`dvlan`). Backup RADIUS servers (the wizard's Backup1/Backup2) were not configured, so their labels are
unmeasured.
