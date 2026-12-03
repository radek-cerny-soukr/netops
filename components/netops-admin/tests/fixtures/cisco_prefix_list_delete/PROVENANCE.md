# IOS XE prefix-list entry deletion

`iosxe-prefix-no-seq.txt` records the IOS XE 17.18.2 response on an IOL XE virtual router on 2026-12-02. The device refused the abbreviated `no ip prefix-list NAME seq N` during the Admin undo of a temporary entry. Only the diagnostic line was captured. The command echo and prompt were omitted. The fixture was passed through `anonymize_fixture.py`.
