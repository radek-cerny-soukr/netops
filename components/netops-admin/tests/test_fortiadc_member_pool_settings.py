"""The profile member workflow checks HA and approved plan before member health."""
from netops_admin import execute
from netops_core.plugins.ft.plan import fortiadc
from netops_admin.errors import Rejected
from test_fortiadc_adc_ha_state import SECONDARY, Wire, change
from test_fortiadc_adc_pool_members import POOL
from test_fortiadc_admin_runtime import make_runtime

ANY_HASH = "0" * 64


def test_the_journaled_preview_on_a_secondary_says_the_write_would_be_refused(tmp_path):
    wire = Wire(before={fortiadc.HA_STATUS: SECONDARY})
    runtime = make_runtime(tmp_path, wire)
    preview = execute.preview(runtime, "adc", change())
    assert preview["reason_codes"] == ["fortiadc_ha_secondary"]
    assert fortiadc.HA_PREVIEW_REFUSED in preview["reasons"][0] and not wire.writes
    try:
        applied = execute.apply(runtime, "adc", change(), expected_plan_sha256=ANY_HASH)
    except Rejected as exc:
        applied = {"reasons": exc.reasons, "reason_codes": exc.reason_codes}
    assert applied["reason_codes"] == ["fortiadc_ha_secondary"]
    assert fortiadc.HA_PREVIEW_REFUSED not in applied["reasons"][0] and not wire.writes


def test_a_stale_journaled_pool_member_approval_is_refused_before_the_member_health_is_read(tmp_path):
    """The journaled pool-member profile (execute.apply): HA role, then the approved hash, then the member health. The member changed after the preview and the health became unreadable: the old approval
    is plan_changed without any vs_stat read (before: no_healthy_member after one vs_stat read)."""
    from test_fortiadc_adc_pool_members import MEMBER, POOL_KEY, RS, SMTP, Wire as PoolWire, capture
    from fake_fortiadc_admin import measured
    from test_fortiadc_admin_runtime import request

    command = "show load-balance pool " + POOL
    pools = capture("pools-with-members")
    wire = PoolWire(before={command: pools, "show load-balance pool": pools, "show " + RS: capture("real-ip")},
                    diagnoses={SMTP: capture("runtime-link-discovery-before-" + SMTP)})
    runtime = make_runtime(tmp_path, wire)
    req = request(table=MEMBER, key=POOL_KEY, changes={"pool-member-service-port": 2526})
    preview = execute.preview(runtime, "adc", req)
    assert preview["result"] == "ready", preview
    assert wire.health_reads == [fortiadc.vs_stat_command(SMTP)]
    # the member itself changed after the preview (its cookie, bound by the journaled plan_sha256 through the state
    # before).
    changed = pools.replace("set pool_member_cookie rs13", "set pool_member_cookie rs14")
    assert changed != pools
    wire.answers[command] = wire.answers["show load-balance pool"] = changed
    wire.diagnoses[SMTP] = measured("diagnose_vs_stat_LAP_VS_CHAR.stderr.txt")
    wire.health_reads.clear()
    try:
        applied = execute.apply(runtime, "adc", req, expected_plan_sha256=preview["plan_sha256"])
    except Rejected as exc:
        applied = {"result": "rejected", "reason_codes": exc.reason_codes}
    assert (applied["result"], applied["reason_codes"]) == ("rejected", ["plan_changed"]), applied
    assert wire.health_reads == [] and not wire.writes
