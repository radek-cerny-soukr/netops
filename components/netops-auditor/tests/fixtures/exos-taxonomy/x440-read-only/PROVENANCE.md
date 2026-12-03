# Physical X440-G2 read-only SSH captures

ExtremeXOS 33.7.1 build 6, captured 2026-12-01 over pinned SSH exec.
`show configuration` returned exit status 254 and the recorded denial on
stdout. The fixture normalizes line endings to LF. The replay substitutes
a generic SSH login banner for the separate stderr stream.
`show inline-power info detail ports 5` returned exit status 0. Its
fixture retains the header, administrative state, and final detection field.
The fixture removes trailing terminal padding from the header.
Device labels and intermediate operational fields were omitted.
