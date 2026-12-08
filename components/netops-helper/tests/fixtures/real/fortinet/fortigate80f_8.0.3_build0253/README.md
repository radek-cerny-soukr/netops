# FortiGate 80F, FortiOS 8.0.3 build0253 (HA primary), 2026-12-05

Read in one SSH session of the super_admin test account (19:17 UTC). Strict ED25519 pin, no configuration or console change.

- `lldp_profile_full.txt`: `show full-configuration switch-controller lldp-profile`, unchanged
  (factory profiles; no address, account or secret in it). SSH framing (prompt) removed.
  FortiOS names the two TLV fields `802.1-tlvs` and `802.3-tlvs`.
- `status.txt`: projection of `get system status` to the `Version:` line and the
  `Virtual domain configuration:` line (both unchanged).
