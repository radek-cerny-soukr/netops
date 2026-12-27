"""EOS decisions in the shared Cisco account workflow."""

from ..plan import eos_identity


def family_cisco_change__new_login(reader, device, plan, after_text):
    """Whether the shared check must also verify the subject. Defer Cisco logins to the caller."""
    if device.platform == "eos":
        remote_eos = eos_identity.verify_remote_logins(reader, plan, after_text)
        if not remote_eos:
            eos_identity.fresh_logins(reader)
        return not remote_eos
    return NotImplemented


def family_cisco_prepare__undoes_account(table):
    return table == eos_identity.KEY


def family_cisco_recover__account_after(access, device, plan, text):
    if device.platform == "eos":
        if not eos_identity.verify_remote_logins(access, plan, text):
            eos_identity.fresh_logins(access)
        return True
    return False


def family_cisco_state__bind_profile(plan, bound):
    if plan["platform"] == "eos":
        bound.update(request_sha256=plan["request_sha256"], endpoint_impact=plan.get("endpoint_impact"))
