# Device policy-route lookup

FortiGate VM64 on FortiOS 8.0.2 build 0251, captured on 2026-12-02 with two live SD-WAN members.
A temporary manual rule preferred member 2 for the source and first destination. The second
destination was outside the rule. The `match.out` and `no_match.out` files are replies to
`diagnose ip proute match <dst> <src> <ingress> 6 443 34567`; `policy.out` is the IPROPE policy
lookup for the matched tuple. The prompts and echoes were removed and
`tests/support/anonymize_fixture.py --check` mapped the addresses consistently.
