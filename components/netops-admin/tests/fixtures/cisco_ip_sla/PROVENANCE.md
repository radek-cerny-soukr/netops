The IOS XE 17.18.2 fixture combines the scoped running configuration for one
IP SLA operation with its schedule line. The lab command set explicitly used
`frequency 60`. IOS XE omitted that line from the running configuration.
The target address is from the documentation range and the unrelated rows
are omitted.

The classic IOS case uses the same scoped fixture. IOS 15.9(3)M12 also
omitted the explicit frequency in the native test with an unscheduled
operation. The scheduled classic IOS case is derived from that observation
and the IOS XE schedule line.
