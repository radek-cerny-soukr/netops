# FortiADC packet captures with ARP

Read on 2026-12-26 03:32-03:35 UTC from FortiADC-KVM 7.6.8 build0711 over SSH with a PTY by the system administrator.
Only `diagnose sniffer packet` was run; no setting was changed. Each file is the command echo, the unchanged answer
and the next prompt.

- `capture-arp-unanswered.out`: the appliance asks for a real server that is powered off; interrupted (Ctrl-C) after
  8 s. The device counted 6 packets and printed 5: the last one arrived while the capture was being interrupted.
- `capture-arp-pair.out`: the appliance and its gateway, one request and its reply, count 2 reached.
- `capture-arp-one-host.out`: the gateway only, both directions, interrupted after 45 s, 4 packets. A reply names its
  sender and its MAC address, not the host it was sent to.

Anonymized with fixed replacements: backend network 192.0.2.0/24 (appliance .1, real server .11), management network
203.0.113.0/24 (gateway .1, appliance .81), MAC addresses from 00:00:5e:00:53:00/24 in the notation of the device,
which prints no leading zeros. The cursor sequence with which the terminal wraps a long command echo was removed.
Times and counters are as read. No IPv6 packet was on the link; the fixed filter `host <IPv4>` passes IPv4 and ARP only.
