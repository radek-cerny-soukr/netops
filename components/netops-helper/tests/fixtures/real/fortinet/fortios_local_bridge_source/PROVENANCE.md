# Local kernel bridge on hardware switches
Captured on 2026-12-02 from FortiGate 60F, FortiOS 7.6.8 build 3744, and
FortiGate 80F, FortiOS 8.0.2 build 0251. On both, `show system virtual-switch`
identified the requested interface as a hardware switch on `sw0`. The two
files are the respective replies to `diagnose netlink brctl name host internal`.
The prompt was removed. The captures were checked with
`tests/support/anonymize_fixture.py --check`.

[Fortinet description of the Internal Switch Fabric](https://community.fortinet.com/fortigate-3/technical-tip-internal-switch-fabric-isf-explained-228053)
