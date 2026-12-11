# DHCP server reservations, read-only captures (FortiGate-60F, FortiOS 7.6.9 build3752)

FortiGate-60F, FortiOS 7.6.9 build3752 (lab, not a customer device), VDOM mode `disable`. Read-only account with the
`sysgrp`, `netgrp` and the other groups in `read` and `cli-show` enabled; one held SSH session per capture, strict host
key pin. SSH framing (command echo, prompt) removed the way `netops_core.prompt.cleaned` removes it.

- `show_before.txt`: `show system dhcp server` – six servers with one IP range each; one MAC reservation (server 6)
  that holds no lease.
- `show_reserved.txt`: the same command after a temporary lab change by a separate read-write account: server 4 got a
  second IP range (its first range was shortened) and a MAC reservation with a locally administered MAC and an unused
  address. The change was removed afterwards; the following capture was byte-identical to `show_before.txt`.
- `lease_list_reserved.txt`: `execute dhcp lease-list` taken in the same session as `show_reserved.txt`: one lease on
  `fortilink`, none for either reservation.

Derived variants (not captured as such):

- `show_refused_derived.txt`: the refusal FortiOS prints to an account profile without the command
  (`Unknown action 0`, measured on the same model with FortiOS 7.6.8 for `execute dhcp lease-list` and for
  `diagnose` commands, see `../fortigate60f_7.6.8_dhcp_dns/README.md`). The tested read-only profile was not refused.
- The tests cut `show_reserved.txt` inside a server (reply cut short), replace a reservation's MAC line with an
  option-82 type, and use only the header and the closing `end` (no server).

Anonymised with `tests/support/anonymize_fixture.py --check` (MAC, IPv4, serial number and a reservation description;
`show_before.txt`, `show_reserved.txt` and `lease_list_reserved.txt` with one mapping). Only the first three /24
networks keep their host octets; the addresses of further networks are numbered independently, so their range order is
not kept. The mapping file stayed on the test host (not in the repository).
