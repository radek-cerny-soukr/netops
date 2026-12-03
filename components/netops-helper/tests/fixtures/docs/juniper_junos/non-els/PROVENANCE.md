# Junos non-ELS CLI outputs

- `ex-vlans.out` comes from the non-ELS EX4200 example in
  [Bridging and VLANs](https://www.juniper.net/documentation/us/en/software/junos/multicast-l2/topics/topic-map/bridging-and-vlans.html).
  Blank tag and wrapped membership columns are preserved.
- `ex-mac-excerpt.out` is the published non-ELS excerpt in
  [show ethernet-switching table](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-ethernet-switching-table-qfx-series.html).
  MAC addresses were substituted. The published totals intentionally exceed the visible rows.
- `mx-domains.out` is the `show bridge domain extensive` example in
  [Layer 2 Bridging, Address Learning, and Forwarding](https://www.juniper.net/documentation/us/en/software/junos/bridging-learning/bridging-learning.pdf#page=33).
- `mx-mac.out` follows the first
  [show bridge mac-table](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-bridge-mac-table-command.html)
  excerpt with anonymized MAC addresses.
- `stp-ports.out` is a selected instance from the
  [Spanning-Tree Protocols User Guide](https://www.juniper.net/documentation/us/en/software/junos/stp-l2/stp-l2.pdf#page=131).
  The table was rendered as CLI columns, and the MAC suffixes were substituted.
