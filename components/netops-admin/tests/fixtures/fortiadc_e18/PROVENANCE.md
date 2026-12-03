# FortiADC operational readbacks

`capacity.out`, `neighbors.out`, `handshake.out`, `session.out` and `session-active.out` are anonymized excerpts from pinned SSH on FortiADC-KVM 7.6.7 build0676. The capture took place on 2026-12-02 and used the command named in the test. The tests derive nonzero counters, empty interface state and later boot times from these reads to model independent pre-action and post-action observations.

The captured session statistics contain cumulative lookups, hits, misses, reuse successes and timeouts, alongside a reuse success rate when there are lookups. The occupancy regression adds a modeled current-cache-entry line to the captured active output. The ARP race tests derive the changed MACs and additional rows from the captured neighbor table layout.

The HA model derives a synchronized pair from the vendor CLI excerpts already attributed in [the HA state fixtures](../fortiadc_adc_ha_state/PROVENANCE.md). The model varies local sync reports, delays election, and models removal of forced standby while the local node stays secondary. The PTY fixture uses the FortiADC 7.6 standby acknowledgement without a role change. [Fortinet FortiADC 7.6 New Features](https://docs.fortinet.com/document/fortiadc/7.6.0/new-features/251331/new-and-enhanced-cli-commands-to-force-ha-nodes-into-standby-mode)
