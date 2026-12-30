"""Linux XFRM security association keys."""


def xfrm_rule(_rule):
    return ("ipsec-sa-key", "linux-xfrm", _rule(r"^\s*(?:enc|auth|auth-trunc|aead)\s+\S+\(\S+\)\s+(?:0x)?"))
