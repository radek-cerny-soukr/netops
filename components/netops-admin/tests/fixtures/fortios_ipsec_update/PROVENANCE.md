# FortiOS IPsec update fixtures

Read on 2026-12-10, read-only, one SSH session per device and REST GET with a read-only API token:

- FortiGate-60F, FortiOS 7.6.9 build3752: SSH as the read-only test account; REST GET `/api/v2/cmdb/vpn.ipsec/phase1-interface` and `/api/v2/cmdb/vpn.ipsec/phase2-interface`.
- FortiGate-80F HA primary, FortiOS 8.0.3 build0253: SSH as the lab administrator with `show` commands only; REST GET of the same two paths.

IPv4 addresses, serial numbers, a person's administrator name, the names of the lab gateways and selectors (`host01`, `host02`) and their comments (`port-desc-01`, `port-desc-02`) were replaced with `components/netops-helper/tests/support/anonymize_fixture.py --check`.
In `phase2-show-8.0.3.txt`, `rest-phase1-8.0.3.json` and `rest-phase2-8.0.3.json` the names of the 8.0.3 gateways and selectors and every reference to them were replaced in one run of the same tool with one mapping (`host01` to `host06`); these placeholders are independent of the 7.6.9 names.
No value of a secret is stored. In the Phase 1 output, FortiOS printed `set psksecret ENC <ciphertext>`. The ciphertext is replaced with `SYNTHETIC-MASKED`.
The REST excerpts omit `psksecret`, `psksecret-remote` and `auto-discovery-psk`.

| File | Command | Form |
|---|---|---|
| `phase1-show-7.6.9.txt` | `show vpn ipsec phase1-interface` | whole answer, ciphertext masked |
| `phase2-show-7.6.9.txt` | `show vpn ipsec phase2-interface` | whole answer |
| `phase2-full-7.6.9.txt` | `show full-configuration vpn ipsec phase2-interface` | whole answer: `set pfs enable` precedes `set dhgrp`; `phase2-show-7.6.9.txt` shows the same selectors without `pfs enable` |
| `phase2-show-8.0.3.txt` | `show vpn ipsec phase2-interface` | whole answer; the selectors hold `addke1`, an attribute outside the IPv4 selector profile |
| `log-fortianalyzer-8.0.3.txt` | `show log fortianalyzer setting` | whole answer (export enabled) |
| `log-syslogd-8.0.3.txt` | `show log syslogd setting` | whole answer (all defaults, export disabled) |
| `log-readers-8.0.3.txt` | `show system accprofile`, `show system admin`, `show system api-user` | excerpt: only the `config`, `edit`, `next` and `end` lines, plus `set loggrp` lines in profiles and `set accprofile` lines in administrators and API users; profiles without a `loggrp` line keep the default `none` |
| `rest-phase1-7.6.9.json`, `rest-phase1-8.0.3.json` | REST GET `vpn.ipsec/phase1-interface` | excerpt: response metadata without serial number and revision, and the listed fields of each result |
| `rest-phase2-7.6.9.json`, `rest-phase2-8.0.3.json` | REST GET `vpn.ipsec/phase2-interface` | excerpt as above; `proposal` and `dhgrp` are strings |

The 8.0.3 objects are the management tunnels of the device and are out of scope for a write. The update tests on 8.0.3 seed the simulator with the 7.6.9 gateway and selector. That object is derived for the 8.0.3 simulator; its REST path, key, and option-list string form come from the 8.0.3 REST excerpts.

## Live Admin answer (2026-12-10)

`live-phase2-preview-comments-8.0.3.json` is the JSON answer of `admin preview` from the live acceptance of the IPsec update on a lab FortiGate-80F HA primary, FortiOS 8.0.3 build0253, 2026-12-10 23:30:48 UTC: an update of `proposal` and `dhgrp` of a lab selector, which holds `comments`. The device name of the inventory is replaced with `lab` and the selector name with `host01`; the step-timing line that the test harness appended after the JSON is left out. Admin refused the update before the fix with `object 'host01' holds configuration outside the profile: comments`; `test_fortios_ipsec_update.py` keeps that refusal as the regression reference.
