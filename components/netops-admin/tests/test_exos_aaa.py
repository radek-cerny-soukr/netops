"""ExtremeXOS accounts, RADIUS/TACACS+ servers, SNMPv3, MAC network login and voice VLAN and the
vault secret transport of ExtremeXOS (exos_secrets), 1.0.16.

The check account answers come from the lab X440-G2-12p-10G4 with 33.7.1.6-patch1-11 (fixtures/exos_aaa,
PROVENANCE.md); the fake switch writes the configuration lines in the forms measured on the same switch."""
import json
import re
import shlex
from pathlib import Path

import pytest

from fake_exos import FakeExos
from netops_admin import engine, execute, profiles, plugin_host
from netops_admin.config import DEFAULT_LIMITS, Config, Device
from netops_admin.errors import Rejected
from test_execute_exos import request, steps

netlogin = plugin_host.xt_layer("plan.exos_netlogin")

aaa = plugin_host.xt_layer("plan.exos_aaa")
exos = plugin_host.xt_layer("plan.exos")
exos_secrets = plugin_host.xt_layer("plan.exos_secrets")

FIXTURES = Path(__file__).parent / "fixtures" / "exos_aaa"
VAULT = {"SVC_BACKUP_PW": "Pw-first.1234", "SVC_BACKUP_PW2": "Pw-second.5678", "RADIUS_LAB": "Rad1usSharedSecret42",
         "TACACS_LAB": "TacacsSharedSecret77", "SNMP_AUTH": "AuthPass.0001", "SNMP_PRIV": "PrivPass.0002",
         "BAD_VALUE": "has space inside"}
SECRETS = [value for name, value in VAULT.items() if name != "BAD_VALUE"]
TOKEN = "$5$saltsalt$" + "h" * 43
# the encrypted shared secret of the measured check answers (fixtures, the anonymized value of PROVENANCE.md)
CHECK_SECRET = "#$QUFBQUFBQUFBQUFBQUFBQQ=="


def fixture(name):
    return (FIXTURES / ("x440__%s.out" % name)).read_text(encoding="utf-8")


# measured check account answers --------------------------------------------------------------------------------------

def test_measured_radius_and_tacacs_answers():
    assert aaa.radius_state(fixture("radius"), "netlogin-primary") == {
        "server": "192.0.2.66", "port": "1812", "client-ip": "192.0.2.111", "vr": "VR-Default"}
    assert aaa.radius_state(fixture("radius"), "mgmt-access-primary") is None
    assert aaa.radius_state(fixture("radius"), "netlogin-secondary") is None
    assert aaa.tacacs_state(fixture("tacacs"), "primary") == {
        "server": "192.0.2.66", "port": "49", "client-ip": "192.0.2.111", "vr": "VR-Default"}
    assert aaa.tacacs_state(fixture("tacacs"), "secondary") is None
    with pytest.raises(Rejected) as caught:
        aaa.radius_state(fixture("radius").replace("    shared secret   :  #$QUFBQUFBQUFBQUFBQUFBQQ==\n", ""),
                         "netlogin-primary")
    assert caught.value.reason_codes == [aaa.UNREADABLE]
    with pytest.raises(Rejected):
        aaa.tacacs_state(fixture("tacacs").replace("TACACS+ Configuration", ""), "primary")


def test_measured_snmpv3_answers():
    assert aaa.snmp_user_state(fixture("snmpv3-user"), "e19-snmp") == {"authentication": "sha", "privacy": "aes-128"}
    assert aaa.snmp_user_state(fixture("snmpv3-user-absent"), "e19-snmp") is None
    assert aaa.snmp_group_state(fixture("snmpv3-group"), fixture("snmpv3-access"), fixture("snmpv3-mib-view"),
                                "e19-grp") == {"user": "e19-snmp", "sec-level": "priv",
                                               "read-view-subtree": "1.3.6.1.2.1.1"}
    assert aaa.snmp_group_state(fixture("snmpv3-group-absent"), fixture("snmpv3-access-absent"),
                                fixture("snmpv3-mib-view-absent"), "e19-grp") is None
    # a partial object is no state of the profile
    assert aaa.snmp_group_state(fixture("snmpv3-group"), fixture("snmpv3-access-absent"),
                                fixture("snmpv3-mib-view"), "e19-grp") == {"user": "other"}
    assert aaa.snmp_target_state(fixture("snmpv3-target-addr"), fixture("snmpv3-target-params"), "e19-ta") == {
        "address": "192.0.2.66", "port": "162", "user": "e19-snmp", "sec-level": "priv"}
    assert aaa.snmp_target_state(fixture("snmpv3-target-addr-absent"), fixture("snmpv3-target-params-absent"),
                                 "e19-ta") is None


def test_measured_account_listing_of_the_write_account():
    text = fixture("accounts-write")
    assert aaa.account_state(text, "e19-acct") == {"role": "user", "state": "enabled"}
    assert aaa.account_state(text, "netops-admin") == {"role": "admin", "state": "enabled"}
    assert aaa.account_state(text, "absent") is None
    with pytest.raises(Rejected):
        aaa.account_state("This user does not have permissions for this command.\n", "e19-acct")


def test_measured_netlogin_and_voice_answers():
    assert netlogin.netlogin_state(fixture("netlogin"), fixture("radius-netlogin")) == {"vlan": "e19-nl",
                                                                                      "radius": "enabled"}
    assert netlogin.port_state(fixture("netlogin-port-11-on"), "11") == {}
    assert netlogin.port_state(fixture("netlogin-port-11-off"), "11") is None
    with pytest.raises(Rejected):
        netlogin.port_state(fixture("netlogin-port-11-on"), "5")
    # derived from the measured answer with the client row the switch printed after the RADIUS accept
    accepted = fixture("netlogin-port-11-on").replace(
        "-----------------------------------------------\n(B)",
        "00:00:5e:00:53:e2  0.0.0.0          Yes, Radius       MAC     0              00005E0053E2  \n"
        "-----------------------------------------------\n(B)")
    assert netlogin.clients(accepted) == [("00:00:5e:00:53:e2", "Yes, Radius")]
    assert netlogin.voice_state(fixture("lldp-ports-11-detailed-voice"), "11") == {"vlan": "e19-voice", "dscp": "46"}
    assert netlogin.voice_state(fixture("lldp-ports-11-detailed"), "11") is None
    with pytest.raises(Rejected):
        netlogin.voice_state(fixture("lldp-ports-11-detailed"), "5")


# configuration lines ---------------------------------------------------------------------------------------------------

CONFIG = """#
# Module vlan configuration.
#
create vlan "e19-nl"
configure vlan e19-nl tag 3990
create vlan "voice"
configure vlan voice tag 3991
create vlan "iso"
configure vlan iso tag 3995
configure vlan iso add ports 11 untagged
configure vlan voice add ports 11 tagged
#
# Module aaa configuration.
#
configure radius netlogin primary server 192.0.2.66 1812 client-ip 192.0.2.111 vr VR-Default
configure radius netlogin primary shared-secret encrypted "#$QUFBQUFBQUFBQUFBQUFBQQ=="
configure tacacs primary server 192.0.2.66 49 client-ip 192.0.2.111 vr VR-Default
configure tacacs primary shared-secret encrypted "#$QUFBQUFBQUFBQUFBQUFBQQ=="
enable radius netlogin
create account admin netops-admin encrypted "%s"
create account user e19-acct encrypted "%s"
#
# Module lldp configuration.
#
configure lldp port 11 advertise vendor-specific med capabilities
configure lldp port 11 advertise vendor-specific med policy application voice vlan voice dscp 46
#
# Module netLogin configuration.
#
configure netlogin vlan e19-nl
enable netlogin mac
enable netlogin ports 11 mac
configure netlogin ports 11 mode port-based-vlans
configure netlogin ports 11 no-restart
configure netlogin add mac-list ff:ff:ff:ff:ff:ff 48
#
# Module snmpMaster configuration.
#
configure snmpv3 engine-id 03:88:7e:25:f5:56:67
configure snmpv3 add user "e19-snmp" engine-id 80:00:07:7c:03:88:7e:25:f5:56:67 authentication sha auth-encrypted hex 23:24:41:41 privacy aes 128 privacy-encrypted hex 23:24:42:42
configure snmpv3 add group "e19-grp" user "e19-snmp" sec-model usm
configure snmpv3 add access "e19-grp" sec-model usm sec-level priv read-view "e19-grp" notify-view "e19-grp"
configure snmpv3 add mib-view "e19-grp" subtree 1.3.6.1.2.1.1 type included
configure snmpv3 add target-addr "e19-ta" param "e19-ta" ipaddress 192.0.2.66 transport-port 162 vr "VR-Default" tag-list "defaultNotify"
configure snmpv3 add target-params "e19-ta" user "e19-snmp" mp-model snmpv3 sec-model usm sec-level priv
#
# Module telnetd configuration.
#
""" % (TOKEN, TOKEN)


def states(text, table):
    snapshot = exos.load(text, "33.7.1.6")
    return {key: (entry.attributes, entry.unsupported) for key, entry in snapshot.entries(table).items()}


def test_measured_configuration_lines_become_states():
    assert states(CONFIG, aaa.ACCOUNT) == {"netops-admin": ({"role": "admin"}, []), "e19-acct": ({"role": "user"}, [])}
    assert states(CONFIG, aaa.RADIUS) == {"netlogin-primary": ({"server": "192.0.2.66", "port": "1812",
                                                                "client-ip": "192.0.2.111", "vr": "VR-Default"}, [])}
    assert states(CONFIG, aaa.TACACS)["primary"][0]["port"] == "49"
    assert states(CONFIG, aaa.SNMP_USER) == {"e19-snmp": ({"authentication": "sha", "privacy": "aes-128"}, [])}
    assert states(CONFIG, aaa.SNMP_GROUP) == {"e19-grp": ({"user": "e19-snmp", "sec-level": "priv",
                                                           "read-view-subtree": "1.3.6.1.2.1.1"}, [])}
    assert states(CONFIG, aaa.SNMP_TARGET) == {"e19-ta": ({"user": "e19-snmp", "sec-level": "priv",
                                                           "address": "192.0.2.66", "port": "162",
                                                           "vr": "VR-Default"}, [])}
    assert states(CONFIG, netlogin.NETLOGIN) == {"mac": ({"vlan": "e19-nl", "radius": "enabled"}, [])}
    assert states(CONFIG, netlogin.PORT) == {"11": ({}, [])}
    assert states(CONFIG, netlogin.VOICE) == {"11": ({"vlan": "voice", "dscp": "46"}, [])}


def test_the_new_encryption_of_snmp_user_keys_is_no_change_of_the_rest():
    # measured: a group of the user makes the switch print the keys of that user encrypted anew
    snapshot = exos.load(CONFIG, "33.7.1.6")
    again = exos.load(CONFIG.replace("auth-encrypted hex 23:24:41:41", "auth-encrypted hex 23:24:51:51"), "33.7.1.6")
    for table, key in ((aaa.SNMP_GROUP, "e19-grp"), (aaa.SNMP_TARGET, "e19-ta"), (aaa.ACCOUNT, "e19-acct")):
        assert again.rest_digest(table, key) == snapshot.rest_digest(table, key)
    other = exos.load(CONFIG.replace("mp-model snmpv3 sec-model usm sec-level priv",
                                     "mp-model snmpv3 sec-model usm sec-level authnopriv"), "33.7.1.6")
    assert other.rest_digest(aaa.SNMP_GROUP, "e19-grp") != snapshot.rest_digest(aaa.SNMP_GROUP, "e19-grp")


def test_partial_and_foreign_lines_are_unsupported():
    no_secret = CONFIG.replace('configure radius netlogin primary shared-secret encrypted "#$QUFBQUFBQUFBQUFBQUFBQQ=="\n',
                               "")
    assert states(no_secret, aaa.RADIUS)["netlogin-primary"][1] == ["missing secret"]
    policy = CONFIG.replace("create account user e19-acct", "configure account e19-acct password-policy min-length 9\n"
                            "create account user e19-acct")
    assert states(policy, aaa.ACCOUNT)["e19-acct"][1]
    leftover = re.sub(r"(?m)^enable netlogin (?:ports 11 )?mac *\n", "", CONFIG)
    assert states(leftover, netlogin.NETLOGIN)["mac"][1]
    md5 = CONFIG.replace("authentication sha auth-encrypted", "authentication md5 auth-encrypted")
    assert states(md5, aaa.SNMP_USER)["e19-snmp"][1]


@pytest.mark.parametrize("table,key", [
    (aaa.RADIUS, "netlogin-primary"), (aaa.TACACS, "primary"), (aaa.SNMP_GROUP, "e19-grp"),
    (aaa.SNMP_TARGET, "e19-ta"), (netlogin.PORT, "11"), (netlogin.VOICE, "11"), (netlogin.NETLOGIN, "mac")])
def test_prediction_round_trip_keeps_the_rest(table, key):
    snapshot = exos.load(CONFIG, "33.7.1.6")
    module = exos.scoped_module(table)
    state = snapshot.entries(table)[key].attributes
    removed = exos.load(module.prediction(snapshot, table, key, None), "33.7.1.6")
    assert key not in removed.entries(table)
    restored = exos.load(module.prediction(removed, table, key, state), "33.7.1.6")
    assert restored.entries(table)[key].attributes == state
    assert restored.rest_digest(table, key) == snapshot.rest_digest(table, key)


def test_rendered_commands_hold_only_placeholders():
    refs = {"password": "SVC_BACKUP_PW2", "previous-password": "SVC_BACKUP_PW"}
    assert aaa.render(aaa.ACCOUNT, "svc", None, {"role": "user"}, refs={"password": "SVC_BACKUP_PW"}) == [
        "create account user svc <vault-secret:SVC_BACKUP_PW>"]
    assert aaa.render(aaa.ACCOUNT, "svc", {"role": "user"}, {"role": "user"}, refs=refs) == [
        "configure account svc password <vault-secret:SVC_BACKUP_PW> <vault-secret:SVC_BACKUP_PW2>"]
    assert aaa.safeguard_inverse(aaa.ACCOUNT, "svc", {"role": "user"}, None) == [
        'create account user svc encrypted "<device-secret:password>"']
    assert aaa.safeguard_inverse(aaa.ACCOUNT, "svc", {"role": "user"}, {"role": "user"}) == [
        'configure account svc encrypted "<device-secret:password>"']
    # measured: UPM keeps 255 characters, the encrypted line of an SNMPv3 user is longer: its removal writes no secret
    assert aaa.safeguard_inverse(aaa.SNMP_USER, "u1", {"authentication": "sha", "privacy": "aes-128"}, None) == []
    assert aaa.device_attributes(aaa.SNMP_USER, {"authentication": "sha"}, None) == ()
    assert aaa.device_attributes(aaa.RADIUS, {"server": "192.0.2.66"}, None) == ("shared-secret",)
    server = {"server": "192.0.2.66", "port": "1812", "client-ip": "192.0.2.111", "vr": "VR-Default"}
    assert aaa.render(aaa.RADIUS, "netlogin-primary", None, server, refs={"shared-secret": "RADIUS_LAB"}) == [
        "configure radius netlogin primary server 192.0.2.66 1812 client-ip 192.0.2.111 vr VR-Default "
        "shared-secret <vault-secret:RADIUS_LAB>"]
    assert aaa.render(aaa.RADIUS, "netlogin-primary", server, None) == ["unconfigure radius netlogin server primary"]
    assert aaa.render(aaa.SNMP_USER, "u1", None, {"authentication": "sha", "privacy": "aes-128"},
                      refs={"auth-password": "SNMP_AUTH", "privacy-password": "SNMP_PRIV"}) == [
        "configure snmpv3 add user u1 authentication sha <vault-secret:SNMP_AUTH> privacy aes 128 "
        "<vault-secret:SNMP_PRIV>"]
    assert netlogin.render(netlogin.NETLOGIN, "mac", {"vlan": "nl", "radius": "enabled"}, None) == [
        "disable netlogin mac", "configure netlogin delete mac-list ff:ff:ff:ff:ff:ff 48", "unconfigure netlogin vlan",
        "disable radius netlogin"]


def test_a_placeholder_outside_its_declared_word_is_refused():
    plan = {"predicted": {"before": None, "after": {"role": "user"}}, "exos_secret": {
        "refs": {"password": "SVC_BACKUP_PW"}, "tags": {}, "device_tags": {}},
        "commands": ["create account user svc <vault-secret:SVC_BACKUP_PW>"], "inverse": ["delete account svc"]}
    exos_secrets.check_plan(aaa, aaa.ACCOUNT, plan)
    for commands in (["configure snmp syscontact <vault-secret:SVC_BACKUP_PW>"],
                     ["create account user <vault-secret:SVC_BACKUP_PW> x"],
                     ["create account user svc <vault-secret:OTHER>"],
                     ["create account user svc <device-secret:password>"]):
        with pytest.raises(Rejected) as caught:
            exos_secrets.check_plan(aaa, aaa.ACCOUNT, dict(plan, commands=commands))
        assert caught.value.reason_codes == [exos_secrets.REF_UNUSABLE]
    with pytest.raises(Rejected):
        exos_secrets.check_plan(aaa, aaa.ACCOUNT, dict(plan, predicted={"before": None,
                                                                         "after": {"role": "<vault-secret:X>"}}))


# the transport -----------------------------------------------------------------------------------------------------

def bundle(device=None):
    attribute = profiles.find_profile("exos", "account", "33.7.1.6").attributes["password-ref"]
    previous = profiles.find_profile("exos", "account", "33.7.1.6").attributes["previous-password-ref"]
    return exos_secrets.ExosSecrets({"password": ("SVC_BACKUP_PW2", attribute),
                                     "previous-password": ("SVC_BACKUP_PW", previous)},
                                    {"SVC_BACKUP_PW2": VAULT["SVC_BACKUP_PW2"], "SVC_BACKUP_PW": VAULT["SVC_BACKUP_PW"]},
                                    device)


def test_resolve_hide_and_mask():
    secrets = bundle({"password": TOKEN})
    line = secrets.resolve("configure account svc password <vault-secret:SVC_BACKUP_PW> <vault-secret:SVC_BACKUP_PW2>")
    assert line == "configure account svc password %s %s" % (VAULT["SVC_BACKUP_PW"], VAULT["SVC_BACKUP_PW2"])
    assert secrets.resolve('configure account svc encrypted "<device-secret:password>"') == \
        'configure account svc encrypted "%s"' % TOKEN
    with pytest.raises(exos_secrets.SecretUnusable):
        secrets.resolve("create account user svc <vault-secret:NOT_LOADED>")
    with pytest.raises(exos_secrets.SecretUnusable):
        secrets.resolve("configure snmp syscontact %s" % VAULT["SVC_BACKUP_PW"])
    echoed = "sw.1 # " + line + "\nError: something %s\n" % VAULT["SVC_BACKUP_PW2"][:20]
    hidden = secrets.hide(echoed)
    assert VAULT["SVC_BACKUP_PW"] not in hidden and VAULT["SVC_BACKUP_PW2"] not in hidden
    assert secrets.answer_secrets(line) == {VAULT["SVC_BACKUP_PW"], VAULT["SVC_BACKUP_PW2"]}
    assert secrets.mask('configure account svc encrypted "%s"' % TOKEN) == \
        'configure account svc encrypted "<device-secret:password>"'
    assert "ExosSecrets(password, previous-password)" == repr(secrets)
    # redaction version 2: the value is masked, the field name and the rest of the answer stay
    assert exos_secrets.redact("    shared secret   :  #$QUFB==\nIP address : 192.0.2.66") == \
        "    shared secret   :  <redacted-secret>\nIP address : 192.0.2.66"
    assert exos_secrets.redact('configure radius mgmt-access primary server 192.0.2.66 1812 client-ip 192.0.2.2 '
                               'vr VR-Mgmt shared-secret encrypted "#$QUFB=="') == \
        ('configure radius mgmt-access primary server 192.0.2.66 1812 client-ip 192.0.2.2 vr VR-Mgmt shared-secret '
         'encrypted <redacted-secret>')


# Admin flow over the fake switch -----------------------------------------------------------------------------------

LOGIN_OK = "\nSysName:          sw-lab\n"


class AaaExos(FakeExos):
    """The fake switch with the ExtremeXOS AAA, SNMPv3, network login and LLDP-MED lines; apply resolves the secret
    placeholders as the real transport does (spec.resolve) and keeps what it typed."""

    def __init__(self):
        super().__init__()
        self.vlans.update({"e19-nl": {"tag": "3989"}, "voice": {"tag": "3991"}})
        self.managed = {}          # account -> {"role", "password", "token"}
        self.radius, self.tacacs = {}, {}
        self.snmp_users, self.snmp_groups, self.snmp_targets = {}, {}, {}
        self.netlogin, self.netlogin_ports, self.voice = None, set(), {}
        self.typed, self.logins = [], []
        # measured: a group or target-params change of a user prints the keys of the user encrypted anew
        self.snmp_epoch = 0
        self.credential.login = "netops-rw"
        self.tokens = 0
        # accounts the switch lists outside the model of Admin ({name: state}, e.g. a console account of an operator)
        self.other_accounts = {}
        # the State column of the device accounts (self.accounts) in show accounts, Enabled when not named
        self.account_states = {}

    # vault and logins of the access
    def secret_value(self, name):
        if name not in VAULT:
            raise Rejected(["the vault entry %s cannot be loaded (KeyError)" % name])
        return VAULT[name]

    def login_query_status(self, login, password, command):
        self.logins.append(login)
        account = self.managed.get(login)
        if account is None or account["password"] != password:
            raise exos_secrets_access_error()
        return 0, LOGIN_OK

    def apply(self, steps, spec):
        resolve = getattr(spec, "resolve", None)
        resolved = []
        for step in steps:
            if isinstance(step, tuple):
                text = step[1] if resolve is None or step[0] == "ask" else resolve(step[1], self)
                resolved.append((step[0], text) + tuple(step[2:]))
            else:
                resolved.append(step if resolve is None else resolve(step, self))
        self.typed.extend(item if isinstance(item, str) else item[1] for item in resolved)
        return super().apply(resolved, spec)

    def _token(self):
        self.tokens += 1
        return "$5$fake%04d$%s" % (self.tokens, "t" * 43)

    def _command(self, words, automatic):
        handled = self._aaa(words)
        if handled is None:
            return super()._command(words, automatic)
        if handled:
            self.unsaved = True
        return handled

    def _aaa(self, w):
        if w[:3] in (["configure", "snmpv3", "add"], ["configure", "snmpv3", "delete"]) and w[3] in (
                "group", "access", "target-params"):
            self.snmp_epoch += 1
        if w[:2] == ["create", "account"] and len(w) == 5:
            if w[3] in self.managed:
                return False
            self.managed[w[3]] = {"role": w[2], "password": w[4], "token": self._token()}
            return True
        if w[:2] == ["create", "account"] and len(w) == 6 and w[4] == "encrypted":
            self.managed[w[3]] = {"role": w[2], "password": self._from_token(w[5]), "token": w[5]}
            return True
        if w[:2] == ["delete", "account"] and len(w) == 3:
            return self.managed.pop(w[2], None) is not None
        if w[:2] == ["configure", "account"] and len(w) == 6 and w[3] == "password":
            account = self.managed.get(w[2])
            if account is None or account["password"] != w[4]:
                return False
            account.update(password=w[5], token=self._token())
            return True
        if w[:2] == ["configure", "account"] and len(w) == 5 and w[3] == "encrypted":
            self.managed[w[2]].update(password=self._from_token(w[4]), token=w[4])
            return True
        if w[:2] == ["configure", "radius"] and len(w) == 13 and w[4] == "server":
            self.radius["%s-%s" % (w[2], w[3])] = {"server": w[5], "port": w[6], "client-ip": w[8], "vr": w[10],
                                                   "secret": w[12]}
            return True
        if w[:2] == ["configure", "radius"] and len(w) == 11 and w[4] == "server":
            self.radius["%s-%s" % (w[2], w[3])] = {"server": w[5], "port": w[6], "client-ip": w[8], "vr": w[10]}
            return True
        if w[:2] == ["configure", "radius"] and len(w) == 7 and w[4:6] == ["shared-secret", "encrypted"]:
            self.radius["%s-%s" % (w[2], w[3])]["secret"] = ("encrypted", w[6])
            return True
        if w[:2] == ["unconfigure", "radius"] and len(w) == 5 and w[3] == "server":
            return self.radius.pop("%s-%s" % (w[2], w[4]), None) is not None
        if w[:2] == ["configure", "tacacs"] and len(w) == 10 and w[3] == "server":
            self.tacacs[w[2]] = {"server": w[4], "port": w[5], "client-ip": w[7], "vr": w[9]}
            return True
        if w[:2] == ["configure", "tacacs"] and len(w) == 6 and w[3:5] == ["shared-secret", "encrypted"]:
            self.tacacs[w[2]]["secret"] = ("encrypted", w[5])
            return True
        if w[:2] == ["configure", "tacacs"] and len(w) == 5 and w[3] == "shared-secret":
            self.tacacs[w[2]]["secret"] = w[4]
            return True
        if w[:3] == ["unconfigure", "tacacs", "server"]:
            return self.tacacs.pop(w[3], None) is not None
        if w[:4] == ["configure", "snmpv3", "add", "user"] and len(w) == 12:
            self.snmp_users[w[4]] = (w[7], w[11])
            return True
        if w[:4] == ["configure", "snmpv3", "add", "user"] and len(w) == 18 and w[5] == "engine-id":
            self.snmp_users[w[4]] = ("encrypted", w[11], w[17])
            return True
        if w[:4] == ["configure", "snmpv3", "delete", "user"]:
            return self.snmp_users.pop(w[4], None) is not None
        if w[:4] == ["configure", "snmpv3", "add", "mib-view"]:
            self.snmp_groups.setdefault(w[4], {})["read-view-subtree"] = w[6]
            return True
        if w[:4] == ["configure", "snmpv3", "add", "group"]:
            self.snmp_groups.setdefault(w[4], {})["user"] = w[6]
            return True
        if w[:4] == ["configure", "snmpv3", "add", "access"]:
            self.snmp_groups.setdefault(w[4], {})["sec-level"] = w[8]
            return True
        if w[:3] == ["configure", "snmpv3", "delete"] and w[3] in ("access", "group", "mib-view"):
            group = self.snmp_groups.get(w[4], {})
            group.pop({"access": "sec-level", "group": "user", "mib-view": "read-view-subtree"}[w[3]], None)
            if not group:
                self.snmp_groups.pop(w[4], None)
            return True
        if w[:4] == ["configure", "snmpv3", "add", "target-params"]:
            self.snmp_targets.setdefault(w[4], {}).update(user=w[6], level=w[12])
            return True
        if w[:4] == ["configure", "snmpv3", "add", "target-addr"]:
            self.snmp_targets.setdefault(w[4], {}).update(address=w[8], port=w[10], vr=w[12])
            return True
        if w[:4] == ["configure", "snmpv3", "delete", "target-addr"]:
            for name in ("address", "port", "vr"):
                self.snmp_targets.get(w[4], {}).pop(name, None)
            return True
        if w[:4] == ["configure", "snmpv3", "delete", "target-params"]:
            self.snmp_targets.pop(w[4], None)
            return True
        if w[:3] == ["configure", "netlogin", "vlan"]:
            self.netlogin = dict(self.netlogin or {}, vlan=w[3])
            return True
        if w == ["enable", "netlogin", "mac"]:
            if not (self.netlogin or {}).get("vlan"):
                return False
            self.netlogin.update(mac=True, maclist=True)
            return True
        if w == ["enable", "radius", "netlogin"]:
            self.netlogin = dict(self.netlogin or {}, radius=True)
            return True
        if w == ["disable", "netlogin", "mac"]:
            self.netlogin.pop("mac", None)
            return True
        if w == ["configure", "netlogin", "delete", "mac-list", "ff:ff:ff:ff:ff:ff", "48"]:
            self.netlogin.pop("maclist", None)
            return True
        if w == ["unconfigure", "netlogin", "vlan"]:
            self.netlogin.pop("vlan", None)
            return True
        if w == ["disable", "radius", "netlogin"]:
            self.netlogin.pop("radius", None)
            self.netlogin = self.netlogin or None
            return True
        if w[:3] in (["enable", "netlogin", "ports"], ["disable", "netlogin", "ports"]) and w[4:] == ["mac"]:
            (self.netlogin_ports.add if w[0] == "enable" else self.netlogin_ports.discard)(w[3])
            return True
        if w[:3] == ["configure", "lldp", "ports"] and w[4:7] == ["advertise", "vendor-specific", "med"]:
            state = self.voice.setdefault(w[3], {})
            if w[7] == "capabilities":
                state["capabilities"] = True
            elif "capabilities" not in state:
                return False
            else:
                state.update(vlan=w[11], dscp=w[13])
            return True
        if w[:3] == ["configure", "lldp", "ports"] and w[4:7] == ["no-advertise", "vendor-specific", "med"]:
            state = self.voice.get(w[3], {})
            if w[7] == "capabilities":
                state.pop("capabilities", None)
            else:
                state.pop("vlan", None)
                state.pop("dscp", None)
            if not state:
                self.voice.pop(w[3], None)
            return True
        return None

    def _from_token(self, token):
        for account in self.managed.values():
            if account["token"] == token:
                return account["password"]
        return self.history_tokens.get(token)

    @property
    def history_tokens(self):
        return {}

    def snapshot(self):
        text = super().snapshot()
        accounts = ['create account %s %s encrypted "%s"' % (state["role"], name, state["token"])
                    for name, state in self.managed.items()]
        servers = []
        for key, state in sorted(self.radius.items()):
            scope, index = key.rsplit("-", 1)
            servers += ["configure radius %s %s server %s %s client-ip %s vr %s"
                        % (scope, index, state["server"], state["port"], state["client-ip"], state["vr"]),
                        'configure radius %s %s shared-secret encrypted "#$%s"' % (scope, index, "RkFLRQ==")]
        for key, state in sorted(self.tacacs.items()):
            servers += ["configure tacacs %s server %s %s client-ip %s vr %s"
                        % (key, state["server"], state["port"], state["client-ip"], state["vr"])]
            if "secret" in state:
                servers.append('configure tacacs %s shared-secret encrypted "#$RkFLRQ=="' % key)
        if (self.netlogin or {}).get("radius"):
            servers.append("enable radius netlogin")
        text = text.replace("# Module aaa configuration.\n#\n",
                            "# Module aaa configuration.\n#\n" + "".join(line + "\n" for line in servers + accounts))
        snmp = []
        for name in self.snmp_users:
            snmp.append('configure snmpv3 add user "%s" engine-id 80:00:07:7c:03 authentication sha auth-encrypted '
                        "hex 23:24:%02x privacy aes 128 privacy-encrypted hex 23:24:42 " % (name, self.snmp_epoch))
        for name, state in self.snmp_groups.items():
            if "user" in state:
                snmp.append('configure snmpv3 add group "%s" user "%s" sec-model usm ' % (name, state["user"]))
            if "sec-level" in state:
                snmp.append('configure snmpv3 add access "%s" sec-model usm sec-level %s read-view "%s" '
                            'notify-view "%s" ' % (name, state["sec-level"], name, name))
            if "read-view-subtree" in state:
                snmp.append('configure snmpv3 add mib-view "%s" subtree %s type included '
                            % (name, state["read-view-subtree"]))
        for name, state in self.snmp_targets.items():
            if "address" in state:
                snmp.append('configure snmpv3 add target-addr "%s" param "%s" ipaddress %s transport-port %s vr "%s" '
                            'tag-list "defaultNotify" ' % (name, name, state["address"], state["port"], state["vr"]))
            snmp.append('configure snmpv3 add target-params "%s" user "%s" mp-model snmpv3 sec-model usm sec-level %s '
                        % (name, state["user"], state["level"]))
        text = text.replace("# Module snmpMaster configuration.\n#\n",
                            "# Module snmpMaster configuration.\n#\n" + "".join(line + "\n" for line in snmp))
        login = []
        state = self.netlogin or {}
        if "vlan" in state:
            login.append("configure netlogin vlan %s" % state["vlan"])
        if state.get("mac"):
            login.append("enable netlogin mac ")
        for port in sorted(self.netlogin_ports):
            login += ["enable netlogin ports %s mac " % port, "configure netlogin ports %s mode port-based-vlans" % port,
                      "configure netlogin ports %s no-restart" % port]
        if state.get("maclist"):
            login.append("configure netlogin add mac-list ff:ff:ff:ff:ff:ff 48")
        lldp = []
        for port, item in sorted(self.voice.items()):
            if item.get("capabilities"):
                lldp.append("configure lldp port %s advertise vendor-specific med capabilities" % port)
            if "vlan" in item:
                lldp.append("configure lldp port %s advertise vendor-specific med policy application voice vlan %s "
                            "dscp %s" % (port, item["vlan"], item["dscp"]))
        vlan = "configure vlan voice add ports 6 tagged\nconfigure vlan spare add ports 6 untagged\n" \
               "configure vlan spare add ports 5 untagged\n"
        text = text.replace("configure vlan DATA add ports 1-4 untagged\n",
                            "configure vlan DATA add ports 1-4 untagged\n" + vlan)
        modules = ("#\n# Module lldp configuration.\n#\n" + "".join(line + "\n" for line in lldp)
                   + "#\n# Module netLogin configuration.\n#\n" + "".join(line + "\n" for line in login))
        return text.replace("#\n# Module netTools configuration.", modules + "#\n# Module netTools configuration.")

    def query_status(self, command):
        if command == "show accounts":
            rows = ["%32s     R/W       0       0             0   %s" % (name, self.account_states.get(name, "Enabled"))
                    for name in self.accounts]
            rows += ["%32s     %-3s       0       0             0   Enabled"
                     % (name, "R/W" if state["role"] == "admin" else "RO") for name, state in self.managed.items()]
            rows += ["%32s     R/W       0       0             0   %s" % (name, state)
                     for name, state in self.other_accounts.items()]
            return 0, ("\n                       User Name  Access LoginOK  Failed  Consec. Fail  State\n"
                       "--------------------------------  ------ -------  ------  ------------  --------\n"
                       + "\n".join(rows) + "\n")
        return super().query_status(command)

    def check_query(self, command):
        if command == "show switch":
            return self.answer(command)
        if command == "show vlan Default":
            # the client-ip check of a server reads the addresses of each VLAN of the VR with a primary address
            # (exec_exos._aaa_client_precheck); Default of the VLAN list (x440__show-vlan.out) in the measured form
            # of show vlan <name> (4220, exos_live_1018)
            return ("VLAN Interface with name Default created by user\n"
                    "Admin State:\t Enabled     Tagging:\t802.1Q Tag 1\n"
                    "Description:\t None\n"
                    "Virtual router:\t VR-Default\n"
                    "IPv4 Forwarding:\t Disabled\n"
                    "Primary IP:\t\t 192.0.2.111/24\n"
                    "IPv6:                None\n")
        return super().check_query(command)

    def check_query_status(self, command):
        if command == "show radius":
            text = fixture("radius")
            server = self.radius.get("netlogin-primary")
            if server is None:
                text = text.split("\nPrimary Netlogin RADIUS server:")[0] + "\n\nLegend: An asterisk\n"
            else:
                text = text.replace("192.0.2.66", server["server"]).replace("1812", server["port"])
            return 250, text
        if command == "show tacacs":
            text = fixture("tacacs")
            if "primary" not in self.tacacs:
                text = re.sub(r"Primary Server\s*:\n(?:    .*\n|\n)*", "Primary Server              :  none\n", text)
            return 0, text
        if command.startswith("show snmpv3 "):
            kind, name = command.split()[2:4]
            present = {"user": name in self.snmp_users, "group": "user" in self.snmp_groups.get(name, {}),
                       "access": "sec-level" in self.snmp_groups.get(name, {}),
                       "mib-view": "read-view-subtree" in self.snmp_groups.get(name, {}),
                       "target-addr": "address" in self.snmp_targets.get(name, {}),
                       "target-params": name in self.snmp_targets}[kind]
            text = fixture("snmpv3-%s%s" % (kind, "" if present else "-absent"))
            return 0, text.replace("e19-snmp", "u1").replace("e19-grp", name).replace("e19-ta", name)
        if command == "show netlogin":
            text = fixture("netlogin")
            state = self.netlogin or {}
            if not state.get("mac"):
                text = text.replace("MAC-based ENABLED", "MAC-based DISABLED")
            if "vlan" not in state:
                text = text.replace('"e19-nl"', "<Not Configured>")
            return 0, text
        if command == "show radius netlogin":
            text = fixture("radius-netlogin")
            if not (self.netlogin or {}).get("radius"):
                text = text.replace("Netlogin RADIUS: enabled", "Netlogin RADIUS: disabled")
            return 250, text
        if command.startswith("show netlogin port "):
            port = command.split()[3]
            if port in self.netlogin_ports:
                return 0, fixture("netlogin-port-11-on").replace("Port                          : 11",
                                                                 "Port                          : %s" % port)
            return 0, fixture("netlogin-port-11-off")
        if command.startswith("show lldp ports "):
            port = command.split()[3]
            state = self.voice.get(port, {})
            text = fixture("lldp-ports-11-detailed-voice" if "vlan" in state else "lldp-ports-11-detailed")
            text = text.replace("\n11      ", "\n%-8s" % port)
            if "vlan" in state:
                text = text.replace("VLAN=e19-voice, DSCP=46", "VLAN=%s, DSCP=%s" % (state["vlan"], state["dscp"]))
            return 0, text
        return super().check_query_status(command)


def exos_secrets_access_error():
    from netops_admin.access import AccessError
    return AccessError("query failed: authentication failed")


def make_runtime(tmp_path, device, managed=("svc-backup",), accounts=("admin", "netops-rw")):
    config = Config(
        state_dir=str(tmp_path / "state"), audit_file=str(tmp_path / "audit" / "audit.jsonl"),
        export_status_file=None, notify=None, limits=dict(DEFAULT_LIMITS, changes_per_device_per_hour=60),
        devices={"sw": Device(
            name="sw", platform="exos", address="192.0.2.2", port=22, host_key_fingerprint="SHA256:" + "A" * 43,
            vault="/nonexistent/vault.json", credential="rw", check_credential="ro", firmware="33.7.1.6",
            safeguard_seconds=180, confirm_margin_seconds=45, protected={"ports": ["1"]}, legacy_ssh="rsa-sha1",
            accounts=tuple(accounts), managed_accounts=tuple(managed))})
    from enrollment_helpers import certify
    runtime = execute.Runtime(config, lambda _device: device, sleep=device.advance)
    runtime.monotonic = lambda: device.uptime
    return certify(runtime, device, "sw")


def change(table, key, op, changes, number, impact=None):
    return request(table=table, key=key, op=op, changes=changes, request_id="aaa-test-%04d" % number,
                   **({"endpoint_impact": impact} if impact else {}))


def approved(runtime, item):
    preview = execute.preview(runtime, "sw", item)
    assert preview["result"] == "ready", preview
    return execute.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"]), preview


def undone(runtime, record):
    preview = execute.preview_undo(runtime, record["change_id"], "return the test change", issue=True)
    assert preview["result"] == "ready", preview
    return execute.undo(runtime, record["change_id"], "return the test change",
                        expected_plan_sha256=preview["plan_sha256"]), preview


def stored_text(tmp_path):
    return "\n".join(path.read_text(errors="replace") for path in tmp_path.rglob("*") if path.is_file())


SERVER = {"server": "192.0.2.66", "port": 1812, "client-ip": "192.0.2.111", "vr": "VR-Default"}
SCENARIOS = {
    "radius": ("radius-server", "netlogin-primary", dict(SERVER, **{"shared-secret-ref": "RADIUS_LAB"}), None),
    "tacacs": ("tacacs-server", "primary", dict(SERVER, port=49, **{"shared-secret-ref": "TACACS_LAB"}), None),
    "snmp-user": ("snmpv3-user", "u1", {"authentication": "sha", "privacy": "aes-128",
                                         "auth-password-ref": "SNMP_AUTH", "privacy-password-ref": "SNMP_PRIV"}, None),
    "netlogin": ("netlogin-mac", "mac", {"vlan": "e19-nl", "radius": "enabled"}, None),
    "voice": ("lldp-voice", "6", {"vlan": "voice", "dscp": 46}, "6"),
}


@pytest.mark.parametrize("name", SCENARIOS)
def test_confirmed_create_and_exact_undo(tmp_path, name):
    table, key, changes, impact = SCENARIOS[name]
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    baseline = transport.snapshot()
    record, preview = approved(runtime, change(table, key, "create", changes, 1, impact))
    assert record["result"] == "confirmed", (steps(record), record.get("postcheck_differences"), record.get("reason"))
    assert transport.snapshot() != baseline and transport.saves == 0
    returned, _ = undone(runtime, record)
    assert returned["result"] == "confirmed", (steps(returned), returned.get("reason"))
    assert transport.snapshot() == baseline and not transport.timers
    if table in aaa.FRESH_LOGIN_TABLES:
        assert "aaa_fresh_logins" in steps(record)
    text = stored_text(tmp_path)
    assert not [value for value in SECRETS if value in text]
    assert not [value for value in SECRETS if value in json.dumps(preview)]


def test_snmp_group_and_target_follow_their_user(tmp_path):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    baseline = transport.snapshot()
    user, _ = approved(runtime, change("snmpv3-user", "u1", "create", SCENARIOS["snmp-user"][2], 1))
    group, _ = approved(runtime, change("snmpv3-group", "g1", "create", {
        "user": "u1", "sec-level": "priv", "read-view-subtree": "1.3.6.1.2.1.1"}, 2))
    target, _ = approved(runtime, change("snmpv3-target", "t1", "create", {
        "address": "192.0.2.66", "port": 162, "vr": "VR-Default", "user": "u1", "sec-level": "priv"}, 3))
    assert [item["result"] for item in (user, group, target)] == ["confirmed"] * 3
    for record in (target, group, user):
        returned, _ = undone(runtime, record)
        assert returned["result"] == "confirmed", returned
    assert transport.snapshot() == baseline


def test_the_undo_of_an_snmpv3_user_waits_for_its_groups_and_targets(tmp_path):
    """The undo of a user create is refused while a group or a target-params names the user (it would stay without
    its user); after their own undos the user is removed."""
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    baseline = transport.snapshot()
    user, _ = approved(runtime, change("snmpv3-user", "u1", "create", SCENARIOS["snmp-user"][2], 1))
    group, _ = approved(runtime, change("snmpv3-group", "g1", "create", {
        "user": "u1", "sec-level": "priv", "read-view-subtree": "1.3.6.1.2.1.1"}, 2))
    target, _ = approved(runtime, change("snmpv3-target", "t1", "create", {
        "address": "192.0.2.66", "port": 162, "vr": "VR-Default", "user": "u1", "sec-level": "priv"}, 3))
    assert [item["result"] for item in (user, group, target)] == ["confirmed"] * 3
    blocks = len(transport.applied_blocks)
    for expected in (["snmpv3-group g1", "snmpv3-target t1"], ["snmpv3-group g1"]):
        refused = execute.preview_undo(runtime, user["change_id"], "return the test change", issue=True)
        assert refused["result"] != "ready" and refused["reason_codes"] == [aaa.DELETE_REFUSED], refused
        assert all(name in refused["reasons"][0] for name in expected), refused
        assert len(transport.applied_blocks) == blocks and "u1" in transport.snmp_users
        if expected[-1] == "snmpv3-target t1":
            assert undone(runtime, target)[0]["result"] == "confirmed"
        blocks = len(transport.applied_blocks)
    assert undone(runtime, group)[0]["result"] == "confirmed"
    assert undone(runtime, user)[0]["result"] == "confirmed"
    assert transport.snapshot() == baseline


def test_snmp_user_references_name_every_group_and_target_line():
    marker = "# Module snmpMaster configuration.\n#\n"
    assert marker in CONFIG
    snapshot = exos.load(CONFIG.replace(marker, marker + "".join(line + "\n" for line in (
        'configure snmpv3 add group "G2" user "U1" sec-model usm ',
        'configure snmpv3 add target-params "T2" user "u1" mp-model snmpv3 sec-model usm sec-level authnopriv ',
        'configure snmpv3 add group "other" user "u10" sec-model usm '))), "33.7.1.6")
    found = aaa.snmp_user_references(snapshot, "u1")
    assert "snmpv3-group G2" in found and "snmpv3-target T2" in found and "snmpv3-group other" not in found


def test_account_create_rotate_delete_and_their_undos(tmp_path):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    baseline = transport.snapshot()
    created, preview = approved(runtime, change("account", "svc-backup", "create",
                                                {"role": "user", "password-ref": "SVC_BACKUP_PW"}, 1))
    assert created["result"] == "confirmed", created
    assert preview["commands"] == ["create account user svc-backup <vault-secret:SVC_BACKUP_PW>"]
    assert transport.managed["svc-backup"]["password"] == VAULT["SVC_BACKUP_PW"]
    assert "svc-backup" in transport.logins and "aaa_fresh_logins" in steps(created)
    rotated, preview = approved(runtime, change("account", "svc-backup", "update", {
        "password-ref": "SVC_BACKUP_PW2", "previous-password-ref": "SVC_BACKUP_PW"}, 2))
    assert rotated["result"] == "confirmed", rotated
    assert transport.managed["svc-backup"]["password"] == VAULT["SVC_BACKUP_PW2"]
    # the timed safeguard restores the encrypted value of the switch, read in the same operation
    safeguard = [step for block in transport.applied_blocks for step in block
                 if isinstance(step, tuple) and step[0] == "raw" and "encrypted" in step[1]]
    assert safeguard and safeguard[-1][1].startswith('configure account svc-backup encrypted "$5$fake')
    back, _ = undone(runtime, rotated)
    assert back["result"] == "confirmed", back
    assert transport.managed["svc-backup"]["password"] == VAULT["SVC_BACKUP_PW"]
    deleted, preview = approved(runtime, change("account", "svc-backup", "delete", {"password-ref": "SVC_BACKUP_PW"}, 3))
    assert deleted["result"] == "confirmed", deleted
    assert "svc-backup" not in transport.managed
    recreated, _ = undone(runtime, deleted)
    assert recreated["result"] == "confirmed", recreated
    assert transport.managed["svc-backup"]["password"] == VAULT["SVC_BACKUP_PW"]
    gone, _ = undone(runtime, created)
    assert gone["result"] == "confirmed", gone
    assert transport.snapshot() == baseline
    assert set(VAULT["SVC_BACKUP_PW"] for line in transport.typed if VAULT["SVC_BACKUP_PW"] in line)
    text = stored_text(tmp_path)
    assert not [value for value in SECRETS if value in text]
    assert "$5$fake" not in text


def test_secret_value_never_stored(tmp_path):
    """Every vault value reaches only the typed lines of the transport: no plan, journal, audit, preview or error holds
    it, and no encrypted device value either."""
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    answers = []
    check_query_status = transport.check_query_status

    def recorded(command):
        status, text = check_query_status(command)
        answers.append(text)
        return status, text

    transport.check_query_status = recorded
    shown = []
    for number, (name, (table, key, changes, impact)) in enumerate(SCENARIOS.items(), 1):
        record, preview = approved(runtime, change(table, key, "create", changes, number, impact))
        shown += [json.dumps(record), json.dumps(preview)]
        if table in ("radius-server", "tacacs-server"):
            undo, undo_preview = undone(runtime, record)
            assert undo["result"] == "confirmed", undo
            shown += [json.dumps(undo), json.dumps(undo_preview)]
    record, preview = approved(runtime, change("account", "svc-backup", "create",
                                               {"role": "admin", "password-ref": "SVC_BACKUP_PW"}, 20))
    shown += [json.dumps(record), json.dumps(preview)]
    typed = "\n".join(transport.typed)
    assert all(value in typed for value in (VAULT["RADIUS_LAB"], VAULT["SNMP_AUTH"], VAULT["SVC_BACKUP_PW"]))
    # the check account really answered with the encrypted secret of the switch (the measured form of show radius,
    # show radius netlogin and show tacacs, fixture value): it must not reach a stored text, a preview or a record
    assert sum(CHECK_SECRET in answer for answer in answers) >= 4, len(answers)
    text = stored_text(tmp_path) + "\n".join(shown)
    assert not [value for value in SECRETS if value in text]
    assert "#$RkFLRQ==" not in text and "$5$fake" not in text
    assert CHECK_SECRET not in text and CHECK_SECRET.strip("#$=") not in text
    assert not [part for part in shown if CHECK_SECRET in part]


@pytest.mark.parametrize("module,table,command,status,name", [
    (aaa, "radius-server", "show radius", 250, "radius"),
    (aaa, "tacacs-server", "show tacacs", 0, "tacacs"),
    (netlogin, "netlogin-mac", "show radius netlogin", 250, "radius-netlogin"),
])
def test_a_check_answer_is_redacted_when_read(module, table, command, status, name):
    """The encrypted secret the switch prints in show radius / show tacacs (measured: "shared secret : #$<base64>")
    never leaves the read: the answer _read passes on keeps the field, its value is <redacted-secret>."""
    raw = fixture(name)
    assert CHECK_SECRET in raw
    access = type("Check", (), {"check_query_status": lambda self, wanted: (status, raw),
                                "query_status": lambda self, wanted: (status, raw)})()
    text = module._read(access, table, command)
    assert CHECK_SECRET not in text and "#$" not in text
    assert re.search(r"(?im)^\s*shared secret\s*:\s*<redacted-secret>\s*$", text)
    # nothing else of the answer changes
    assert text.replace(exos_secrets.REDACTED, CHECK_SECRET) == raw
    if module is aaa:
        state = aaa.radius_state(text, "netlogin-primary") if name == "radius" else aaa.tacacs_state(text, "primary")
        assert state == {"server": "192.0.2.66", "port": "1812" if name == "radius" else "49",
                         "client-ip": "192.0.2.111", "vr": "VR-Default"}
    else:
        assert netlogin.netlogin_state(fixture("netlogin"), text) == {"vlan": "e19-nl", "radius": "enabled"}


def test_an_unset_or_foreign_secret_field_stays_unreadable_after_the_redaction():
    """The redaction replaces a value only: an empty secret field stays empty (the readback refuses it), every
    encrypted form of ExtremeXOS (#$..., $5$..., a long hex key) is replaced wherever it stands."""
    empty = fixture("radius").replace("  " + CHECK_SECRET, "  ")
    with pytest.raises(Rejected) as caught:
        aaa.radius_state(exos_secrets.redact_values(empty), "netlogin-primary")
    assert caught.value.reason_codes == [aaa.UNREADABLE]
    other = ('Shared secret : $5$saltsalt$hash\nkey : 0a:' + ":".join(["0b"] * 16) + '\n  privacy-encrypted : x1\n'
             'line with #$QkJC== inside')
    hidden = exos_secrets.redact_values(other)
    assert "$5$" not in hidden and "0b:0b" not in hidden and "x1" not in hidden and "QkJC" not in hidden
    assert hidden.count(exos_secrets.REDACTED) == 4


@pytest.mark.parametrize("table,key,op,changes,code", [
    ("account", "netops-rw", "delete", {"password-ref": "SVC_BACKUP_PW"}, aaa.PROTECTED),
    ("account", "other", "create", {"role": "user", "password-ref": "SVC_BACKUP_PW"}, aaa.PROTECTED),
    ("account", "admin", "create", {"role": "user", "password-ref": "SVC_BACKUP_PW"}, None),
    ("account", "svc-backup", "create", {"role": "user"}, exos_secrets.REF_UNUSABLE),
    ("account", "svc-backup", "create", {"role": "user", "password-ref": "MISSING"}, exos_secrets.REF_UNUSABLE),
    ("account", "svc-backup", "create", {"role": "user", "password-ref": "BAD_VALUE"}, exos_secrets.VALUE_UNSUPPORTED),
    ("radius-server", "netlogin-primary", "create", dict(SERVER), exos_secrets.REF_UNUSABLE),
    ("radius-server", "netlogin-primary", "create", dict(SERVER, vr="VR-Other", **{"shared-secret-ref": "RADIUS_LAB"}),
     None),
    ("snmpv3-group", "g1", "create", {"user": "absent", "sec-level": "priv", "read-view-subtree": "1.3.6.1"},
     aaa.SCOPE),
    ("snmpv3-user", "v1v2c_ro", "create", SCENARIOS["snmp-user"][2], aaa.SCOPE),
    ("netlogin-mac", "mac", "create", {"vlan": "DATA", "radius": "enabled"}, netlogin.SCOPE),
    ("netlogin-port", "5", "create", {}, netlogin.SCOPE),
    ("lldp-voice", "6", "create", {"vlan": "voice", "dscp": 46}, netlogin.IMPACT),
    ("lldp-voice", "5", "create", {"vlan": "voice", "dscp": 46}, netlogin.SCOPE),
])
def test_refusals_before_any_write(tmp_path, table, key, op, changes, code):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    result = execute.preview(runtime, "sw", change(table, key, op, changes, 1))
    assert result["result"] != "ready", result
    if code is not None:
        assert result["reason_codes"] == [code], result
    assert not transport.applied_blocks


def test_a_server_with_a_secret_is_removed_only_by_its_undo(tmp_path):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    record, _ = approved(runtime, change("radius-server", "netlogin-primary", "create",
                                         SCENARIOS["radius"][2], 1))
    assert record["result"] == "confirmed"
    result = execute.preview(runtime, "sw", change("radius-server", "netlogin-primary", "delete", {}, 2))
    assert result["result"] != "ready" and result["reason_codes"] == [aaa.DELETE_REFUSED], result


def test_a_rotation_with_a_wrong_current_entry_writes_nothing(tmp_path):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    created, _ = approved(runtime, change("account", "svc-backup", "create",
                                          {"role": "user", "password-ref": "SVC_BACKUP_PW"}, 1))
    assert created["result"] == "confirmed"
    blocks = len(transport.applied_blocks)
    result = execute.preview(runtime, "sw", change("account", "svc-backup", "update", {
        "password-ref": "SVC_BACKUP_PW", "previous-password-ref": "SVC_BACKUP_PW2"}, 2))
    assert result["result"] != "ready" and result["reason_codes"] == [aaa.LOGIN], result
    assert len(transport.applied_blocks) == blocks


def test_a_failed_fresh_login_returns_the_change_by_the_safeguard(tmp_path):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    baseline = transport.snapshot()
    original = transport.login_query_status

    def refused(login, password, command):
        if login == "svc-backup" and transport.managed.get(login, {}).get("password") == VAULT["SVC_BACKUP_PW"]:
            raise exos_secrets_access_error()
        return original(login, password, command)
    transport.login_query_status = refused
    record, _ = approved(runtime, change("account", "svc-backup", "create",
                                         {"role": "user", "password-ref": "SVC_BACKUP_PW"}, 1))
    assert record["result"] != "confirmed", record
    assert transport.snapshot() == baseline


def test_netlogin_port_needs_impact_and_the_global_mac_login(tmp_path):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    result = execute.preview(runtime, "sw", change("netlogin-port", "5", "create", {}, 1, "5"))
    assert result["result"] != "ready" and result["reason_codes"] == [netlogin.SCOPE], result
    glob, _ = approved(runtime, change("netlogin-mac", "mac", "create", {"vlan": "e19-nl", "radius": "enabled"}, 2))
    assert glob["result"] == "confirmed", glob
    result = execute.preview(runtime, "sw", change("netlogin-port", "5", "create", {}, 3))
    assert result["result"] != "ready" and result["reason_codes"] == [netlogin.IMPACT], result
    port, _ = approved(runtime, change("netlogin-port", "5", "create", {}, 4, "5"))
    assert port["result"] == "confirmed", port
    blocked = execute.preview(runtime, "sw", change("netlogin-mac", "mac", "delete", {}, 5))
    assert blocked["result"] != "ready"
    for record in (port, glob):
        returned, _ = undone(runtime, record)
        assert returned["result"] == "confirmed", returned
    assert transport.netlogin is None and not transport.netlogin_ports


@pytest.mark.parametrize("table,changes", [
    ("account", {"role": "user", "password-ref": "SVC_BACKUP_PW"}),
    ("radius-server", SCENARIOS["radius"][2]), ("snmpv3-user", SCENARIOS["snmp-user"][2])])
def test_apply_without_the_plan_hash_is_refused(tmp_path, table, changes):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport)
    key = {"account": "svc-backup", "radius-server": "netlogin-primary", "snmpv3-user": "u1"}[table]
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "sw", change(table, key, "create", changes, 1))
    assert caught.value.reason_codes == ["plan_changed"]
    assert not transport.applied_blocks


def test_profiles_and_the_secret_registry():
    loaded = profiles.load_profiles()
    for table in (*aaa.TABLES, *netlogin.TABLES):
        assert loaded[("exos", table)].table_scoped_key and loaded[("exos", table)].measured
    from netops_admin.profiles import check_secret_profiles
    check_secret_profiles(loaded)
    account = loaded[("exos", "account")]
    assert account.attributes["password-ref"].writes == "password"
    assert account.attributes["password-ref"].alphabet == "exos-word"
    assert not profiles.secret_value_valid(account.attributes["password-ref"], "with$dollar1")
    assert not profiles.secret_value_valid(account.attributes["password-ref"], "short")
    assert engine.check_view({"platform": "exos", "table": "snmpv3-target"}, {"vr": "VR-Default", "port": "162"}) == {
        "port": "162"}


def test_managed_accounts_stay_out_of_the_enrollment_fingerprint():
    text = CONFIG
    snapshot = exos.load(text, "33.7.1.6")
    assert exos.accounts(snapshot) == ["e19-acct", "netops-admin"]
    assert exos.accounts(snapshot, ("e19-acct",)) == ["netops-admin"]
    other = text.replace('create account user e19-acct encrypted "%s"' % TOKEN,
                         'create account user e19-acct encrypted "$5$other$x"')
    assert exos.account_fingerprint(exos.load(other, "33.7.1.6"), ("e19-acct",)) == \
        exos.account_fingerprint(snapshot, ("e19-acct",))
    assert exos.account_fingerprint(exos.load(other, "33.7.1.6")) != exos.account_fingerprint(snapshot)


# device configuration -----------------------------------------------------------------------------------------------

def write_config(tmp_path, **device):
    body = {"platform": "exos", "address": "192.0.2.1", "host_key_fingerprint": "SHA256:" + "A" * 43,
            "vault": "/etc/netops-admin/vault.json", "credential": "rw", "check_credential": "ro",
            "firmware": "33.7.1.6", "accounts": ["admin", "netops-rw", "netops-ro"]}
    body.update(device)
    path = tmp_path / "admin.json"
    path.write_text(json.dumps({"version": 1, "state_dir": "/var/lib/a", "audit_file": "/var/lib/a/audit.jsonl",
                                "devices": {"sw": body}}))
    return path


def test_managed_accounts_configuration(tmp_path):
    from netops_admin.config import load_config
    assert load_config(write_config(tmp_path, managed_accounts=["svc-backup"])).devices["sw"].managed_accounts == (
        "svc-backup",)
    assert load_config(write_config(tmp_path)).devices["sw"].managed_accounts == ()
    for change in ({"managed_accounts": ["netops-rw"]}, {"managed_accounts": ["admin"]},
                   {"managed_accounts": ["svc", "svc"]}, {"managed_accounts": ["bad name"]},
                   {"managed_accounts": ["svc"], "platform": "eos"}):
        with pytest.raises(Rejected) as caught:
            load_config(write_config(tmp_path, **change))
        assert "managed_accounts" in caught.value.reasons[0]


def test_managed_account_names_are_compared_without_case(tmp_path):
    """An account name that differs only in case is the same account: the configuration refuses it next to an
    enrollment account, twice, or as the default account admin or user. No other name is reserved: an account outside
    accounts, admin and user is a valid managed account."""
    from netops_admin.config import load_config
    for managed in (["NETOPS-RW"], ["Netops-Ro"], ["svc", "SVC"], ["ADMIN"], ["User"], ["admin"]):
        with pytest.raises(Rejected) as caught:
            load_config(write_config(tmp_path, managed_accounts=managed))
        assert "managed_accounts" in caught.value.reasons[0], managed
        assert "outside accounts and the default accounts admin and user" in caught.value.reasons[0]
    assert load_config(write_config(tmp_path, managed_accounts=["ops-console"])).devices["sw"].managed_accounts == (
        "ops-console",)


@pytest.mark.parametrize("managed,key", [
    # outside accounts and outside managed_accounts: Admin does not manage it, in any letter case (no account name
    # is reserved beyond accounts, admin and user; an account of accounts, admin and user are refused before the
    # precheck already, the precheck itself is test_the_account_precheck_compares_names_without_case)
    (("svc-backup",), "ops-console"),
    (("svc-backup",), "OPS-Console"),
    (("ops-console",), "svc-backup"),
])
def test_an_account_outside_managed_accounts_in_any_case_is_never_managed(tmp_path, managed, key):
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport, managed=managed)
    result = execute.preview(runtime, "sw", change("account", key, "create",
                                                   {"role": "user", "password-ref": "SVC_BACKUP_PW"}, 1))
    assert result["result"] != "ready", result
    assert result["reason_codes"] == [aaa.PROTECTED], result
    assert not transport.applied_blocks


@pytest.mark.parametrize("managed,key", [
    (("NETOPS-RW",), "NETOPS-RW"),      # an enrollment account in another case (a configuration not loaded by load_config)
    (("Admin-X", "NETOPS-RO"), "NETOPS-RO"),  # the login of the check account in another case
    (("svc-backup",), "ops-console"),   # outside accounts and outside managed_accounts
    (("Netops-Rw", "svc-backup"), "netops-RW"),  # an account of accounts named in managed_accounts as well
    (("svc-backup",), "SVC-Backup"),    # not refused: the same managed account in another case
])
def test_the_account_precheck_compares_names_without_case(managed, key):
    """The precheck of an account write (exec_exos._account_prechecks) itself: an enrollment account, a login of
    Admin and an account outside managed_accounts are refused in any letter case (the engine refuses a key that
    differs only in case from an object on the switch already; this guard does not depend on that)."""
    from types import SimpleNamespace
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")
    device = SimpleNamespace(managed_accounts=managed, accounts=("admin", "netops-rw"))
    access = SimpleNamespace(credential=SimpleNamespace(login="netops-rw"),
                             check_credential=SimpleNamespace(login="netops-ro"))
    plan = {"key": key, "prechecks": []}
    if key == "SVC-Backup":
        exec_exos._account_prechecks(access, device, plan, None, {"role": "user"})
        return
    with pytest.raises(Rejected) as caught:
        exec_exos._account_prechecks(access, device, plan, None, {"role": "user"})
    assert caught.value.reason_codes == [aaa.PROTECTED]


def test_an_ordinary_managed_account_name_is_admitted(tmp_path):
    """An ordinary account name (example-ops) outside accounts and named in managed_accounts: the configuration
    admits it and the write path creates it with a confirmation and returns it by the undo."""
    from netops_admin.config import load_config
    assert load_config(write_config(tmp_path, managed_accounts=["example-ops"])).devices["sw"].managed_accounts == (
        "example-ops",)
    transport = AaaExos()
    runtime = make_runtime(tmp_path, transport, managed=("example-ops",))
    record, preview = approved(runtime, change("account", "example-ops", "create",
                                               {"role": "user", "password-ref": "SVC_BACKUP_PW"}, 1))
    assert record["result"] == "confirmed", (steps(record), record.get("reason"))
    assert "example-ops" in transport.managed and transport.logins[-1] == "example-ops"
    assert "example-ops" in json.dumps([step for step in record["steps"] if step["step"] == "aaa_fresh_logins"][0])
    returned, _ = undone(runtime, record)
    assert returned["result"] == "confirmed", (steps(returned), returned.get("reason"))
    assert "example-ops" not in transport.managed


@pytest.mark.parametrize("enrolled,key,op,changes", [
    ("Example-Ops", "Example-Ops", "delete", {"password-ref": "SVC_BACKUP_PW"}),
    ("EXAMPLE-OPS", "EXAMPLE-OPS", "update", {"password-ref": "SVC_BACKUP_PW", "previous-password-ref": "SVC_BACKUP_PW2"}),
])
def test_a_managed_account_name_of_accounts_in_another_case_is_refused(tmp_path, enrolled, key, op, changes):
    """A managed account name (example-ops) that is also an account of accounts in another letter case: the configuration refuses it in
    managed_accounts, and a device configuration that names both (not loaded by load_config) is refused by the write
    path before any write (exos_account_protected)."""
    from netops_admin.config import load_config
    with pytest.raises(Rejected) as caught:
        load_config(write_config(tmp_path, accounts=["admin", "netops-rw", enrolled], managed_accounts=["example-ops"]))
    assert "managed_accounts" in caught.value.reasons[0]
    transport = AaaExos()
    transport.accounts.append(enrolled)
    runtime = make_runtime(tmp_path, transport, managed=("example-ops",), accounts=("admin", "netops-rw", enrolled))
    baseline = transport.snapshot()
    result = execute.preview(runtime, "sw", change("account", key, op, changes, 1))
    assert result["result"] != "ready", result
    assert result["reason_codes"] == [aaa.PROTECTED], result
    assert not transport.applied_blocks and not transport.logins and transport.snapshot() == baseline


MANAGEMENT_SERVERS = {
    "tacacs": SCENARIOS["tacacs"],
    "radius-mgmt-access": ("radius-server", "mgmt-access-primary", dict(SERVER, **{"shared-secret-ref": "RADIUS_LAB"}),
                           None),
}


def _management_written(steps):
    return any((step if isinstance(step, str) else step[1]).startswith(
        ("configure tacacs primary server", "configure radius mgmt-access primary server")) for step in steps)


def _server_present(transport, key):
    return key in (transport.tacacs if key == "primary" else transport.radius)


def _after_tacacs_write(states):
    """on_apply of the fake switch: the State column of show accounts changes when the management server is written."""
    def hook(transport, steps):
        if _management_written(steps):
            transport.account_states.update(states)
    return hook


@pytest.mark.parametrize("states,confirmed", [
    ({}, True),                         # admin and netops-rw listed and enabled, user not listed
    ({"admin": "Disabled"}, False),     # a default account disabled by the change
    ({"netops-rw": "Disabled"}, False), # an account of accounts disabled by the change
])
def test_a_management_login_change_checks_the_protected_accounts(tmp_path, states, confirmed):
    """After a TACACS+ (management login) change the write account reads show accounts: every account of the device
    accounts and the default accounts admin and user that was listed and enabled before the change is still one
    enabled account; otherwise the change is not confirmed. An account outside them (a disabled console account) does
    not count."""
    transport = AaaExos()
    transport.on_apply = _after_tacacs_write(states)
    transport.other_accounts["ops-console"] = "Disabled"
    runtime = make_runtime(tmp_path, transport)
    table, key, changes, impact = SCENARIOS["tacacs"]
    record, _preview = approved(runtime, change(table, key, "create", changes, 1, impact))
    if confirmed:
        assert record["result"] == "confirmed", (steps(record), record.get("reason"))
        logins = json.dumps([step for step in record["steps"] if step["step"] == "aaa_fresh_logins"][0])
        for text in ("admin (listed, enabled)", "netops-rw (listed, enabled)", "user (not listed before the change)"):
            assert text in logins, logins
        assert "ops-console" not in logins
    else:
        assert record["result"] != "confirmed", record
        assert "aaa_login_failed" in steps(record) and "aaa_fresh_logins" not in steps(record)
        assert "primary" not in transport.tacacs


class MeasuredAccounts(AaaExos):
    """The fake switch answering show accounts (write account) with the measured listing of the X440-G2
    (x440__accounts-write.out) and the State column of the named accounts; ``after`` applies when the TACACS+ server
    or the RADIUS mgmt-access server is written. show radius prints a mgmt-access primary server in the measured
    server block under its Switch Management title."""

    def __init__(self, before, after):
        super().__init__()
        self.states, self.after, self.listings = dict(before), dict(after), 0
        self.on_apply = lambda transport, steps: (transport.states.update(self.after) if _management_written(steps)
                                                  else None)

    def check_query_status(self, command):
        server = self.radius.get("mgmt-access-primary")
        if command != "show radius" or server is None or "netlogin-primary" in self.radius:
            return super().check_query_status(command)
        text = fixture("radius").replace("Primary Netlogin RADIUS server:", "Primary Switch Management RADIUS server:")
        return 250, text.replace("192.0.2.66", server["server"]).replace("1812", server["port"])

    def query_status(self, command):
        if command != "show accounts":
            return super().query_status(command)
        self.listings += 1
        text = fixture("accounts-write")
        for name, state in self.states.items():
            text, count = re.subn(r"^(\s*%s\s.*\s)Enabled$" % re.escape(name), r"\g<1>%s" % state, text,
                                  flags=re.MULTILINE)
            assert count == 1, name
        return 0, text


@pytest.mark.parametrize("server", MANAGEMENT_SERVERS)
@pytest.mark.parametrize("before,after,confirmed", [
    ({"user": "Disabled"}, {}, True),                       # user disabled before and after the change
    ({}, {"admin": "Disabled"}, False),                     # admin enabled before, disabled by the change
    ({"user": "Disabled"}, {"admin": "Disabled"}, False),
])
def test_only_accounts_enabled_before_the_change_must_stay_enabled(tmp_path, server, before, after, confirmed):
    """The protected accounts a management login change must keep usable are those listed and enabled in show accounts
    before the write (the precheck of the same operation, measured listing format): the default account user, often
    disabled on a switch, is reported as disabled before the change and does not block the confirmation; admin
    enabled before and disabled by the change refuses it (exos_account_login_failed) and the safeguard returns it.
    The same for a TACACS+ server and a RADIUS mgmt-access server."""
    transport = MeasuredAccounts(before, after)
    runtime = make_runtime(tmp_path, transport)
    table, key, changes, impact = MANAGEMENT_SERVERS[server]
    record, preview = approved(runtime, change(table, key, "create", changes, 1, impact))
    for prechecks in (preview["prechecks"], record["plan"]["prechecks"]):
        line = [line for line in prechecks if line.startswith("protected accounts before the change:")]
        assert len(line) == 1, prechecks
        assert "admin enabled" in line[0] and "user %s" % before.get("user", "Enabled").lower() in line[0], line
    assert transport.listings == 3     # preview, apply precheck, after the write
    if confirmed:
        assert record["result"] == "confirmed", (steps(record), record.get("reason"))
        logins = json.dumps([step for step in record["steps"] if step["step"] == "aaa_fresh_logins"][0])
        for text in ("admin (listed, enabled)", "user (disabled before the change)",
                     "netops-rw (not listed before the change)"):
            assert text in logins, logins
        assert _server_present(transport, key)
    else:
        assert record["result"] != "confirmed", record
        assert "aaa_login_failed" in steps(record) and "aaa_fresh_logins" not in steps(record)
        assert not _server_present(transport, key)
        # fresh_logins itself, with the baseline read by the real precheck before the accounts change
        transport.states = dict(before)
        device = runtime.config.devices["sw"]
        exec_exos_module().plan_prechecks(transport, device, dict(record["plan"], prechecks=[]))
        transport.states.update(after)
        with pytest.raises(Rejected) as caught:
            exec_exos_module().fresh_logins(transport, device, record["plan"])
        assert caught.value.reason_codes == [aaa.LOGIN]


@pytest.mark.parametrize("server", MANAGEMENT_SERVERS)
@pytest.mark.parametrize("at_preview,at_apply,after_write,confirmed", [
    # user enabled at the preview, disabled before the apply and still disabled after the write: the baseline of
    # the apply precheck (disabled) decides, the change is confirmed
    ("Enabled", "Disabled", "Disabled", True),
    # user disabled at the preview, enabled before the apply, disabled by the write: refused, the safeguard returns it
    ("Disabled", "Enabled", "Disabled", False),
])
def test_the_apply_precheck_not_the_preview_is_the_baseline(tmp_path, server, at_preview, at_apply, after_write,
                                                            confirmed):
    """The State of user changes between the preview and the apply. The engine binds no precheck line in the plan
    hash, so the approval stays valid; the confirmation compares the state after the write with the listing of the
    apply precheck (same operation), never with the preview."""
    transport = MeasuredAccounts({"user": at_preview}, {"user": after_write})
    runtime = make_runtime(tmp_path, transport)
    table, key, changes, impact = MANAGEMENT_SERVERS[server]
    item = change(table, key, "create", changes, 1, impact)
    preview = execute.preview(runtime, "sw", item)
    assert preview["result"] == "ready", preview
    assert any("user %s" % at_preview.lower() in line for line in preview["prechecks"]), preview["prechecks"]
    transport.states["user"] = at_apply
    attribute = exec_exos_module().PROTECTED_BEFORE
    after_write_hook = transport.on_apply
    baselines = []

    def capture_baseline(transport, commands):
        if _management_written(commands):
            baselines.append(getattr(transport, attribute)["user"])
        after_write_hook(transport, commands)

    transport.on_apply = capture_baseline
    record = execute.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"])
    assert baselines == [at_apply.lower()]
    assert not hasattr(transport, attribute)
    assert any("user %s" % at_apply.lower() in line for line in record["plan"]["prechecks"]), record["plan"]
    assert transport.states["user"] == after_write
    if confirmed:
        assert record["result"] == "confirmed", (steps(record), record.get("reason"))
        logins = json.dumps([step for step in record["steps"] if step["step"] == "aaa_fresh_logins"][0])
        assert "user (disabled before the change)" in logins and "admin (listed, enabled)" in logins, logins
        assert _server_present(transport, key)
    else:
        assert record["result"] != "confirmed", record
        assert "aaa_login_failed" in steps(record) and "aaa_fresh_logins" not in steps(record)
        assert not _server_present(transport, key)


@pytest.mark.parametrize("server", MANAGEMENT_SERVERS)
@pytest.mark.parametrize("lost", ["baseline", "admin"])
def test_a_missing_baseline_refuses_the_confirmation(tmp_path, server, lost):
    """Without the baseline of the precheck of the same operation (or without the state of one protected account in
    it) the confirmation is refused like another failed check after the write (aaa_login_failed, new login
    unverified) and the safeguard returns the change; nothing is checked another way."""
    transport = MeasuredAccounts({}, {})
    attribute = exec_exos_module().PROTECTED_BEFORE

    def lose(transport, steps):
        if _management_written(steps) and hasattr(transport, attribute):
            if lost == "baseline":
                delattr(transport, attribute)
            else:
                getattr(transport, attribute).pop(lost)
    transport.on_apply = lose
    runtime = make_runtime(tmp_path, transport)
    table, key, changes, impact = MANAGEMENT_SERVERS[server]
    record, _preview = approved(runtime, change(table, key, "create", changes, 1, impact))
    assert record["result"] != "confirmed", record
    assert "aaa_login_failed" in steps(record) and "aaa_fresh_logins" not in steps(record)
    assert record.get("reason") == "new login unverified" or "new login unverified" in json.dumps(record), record
    assert not _server_present(transport, key)


def test_the_account_check_needs_a_complete_baseline():
    """protected_accounts_usable without a baseline (None) or without the state of a protected account refuses
    (exos_account_login_failed); the device accounts of the baseline are read by protected_accounts_before."""
    access = _ShowAccounts(fixture("accounts-write"))
    names = ("netops-ro", "admin", "user")
    before = aaa.protected_accounts_before(access, names)
    assert before == {"netops-ro": "enabled", "admin": "enabled", "user": "enabled"}
    assert aaa.protected_accounts_usable(access, names, before) == (list(names), [], [])
    for incomplete in (None, {name: state for name, state in before.items() if name != "user"},
                       dict(before, admin="unknown")):
        with pytest.raises(Rejected) as caught:
            aaa.protected_accounts_usable(access, names, incomplete)
        assert caught.value.reason_codes == [aaa.LOGIN], incomplete


def exec_exos_module():
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")
    return exec_exos


class _ShowAccounts:
    """The write and check sessions of fresh_logins: show switch answers, show accounts returns the measured listing
    of the write account (x440__accounts-write.out)."""

    def __init__(self, text):
        self.text = text
        self.credential = self.check_credential = None

    def query(self, command):
        return LOGIN_OK

    def check_query(self, command):
        if command == "show vlan":
            # the client-ip check of a server (exec_exos._aaa_client_precheck): the VLAN list of FakeExos
            return (Path(__file__).parent / "fixtures" / "exos_switch_rest" / "x440__show-vlan.out").read_text()
        return LOGIN_OK

    def query_status(self, command):
        assert command == "show accounts"
        return 0, self.text


def test_fresh_logins_reads_the_protected_accounts_of_the_device_in_the_measured_listing():
    """fresh_logins on the measured show accounts of the X440-G2: the device accounts (compared without letter case)
    and admin and user are listed and enabled; a device account the switch does not list is reported, not refused;
    another listed account is not checked."""
    from types import SimpleNamespace
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")
    plan = {"table": "tacacs-server", "key": "primary", "commands": [], "inverse": [],
            "predicted": {"before": None, "after": dict(SERVER, port="49")}}

    def checked(access, device):
        # the baseline comes from the real precheck of the same operation (plan_prechecks), as in an apply
        exec_exos.plan_prechecks(access, device, dict(plan, prechecks=[]))
        return exec_exos.fresh_logins(access, device, plan)

    device = SimpleNamespace(accounts=("NETOPS-RO", "netops-admin", "svc-absent"))
    access = _ShowAccounts(fixture("accounts-write"))
    sessions = checked(access, device)
    assert sessions == ("write, check, netops-ro (listed, enabled), netops-admin (listed, enabled), "
                        "admin (listed, enabled), user (listed, enabled), svc-absent (not listed before the change)")
    # the baseline is used once: a second confirmation without its own precheck is refused
    with pytest.raises(Rejected) as caught:
        exec_exos.fresh_logins(access, device, plan)
    assert caught.value.reason_codes == [aaa.LOGIN]
    disabled = fixture("accounts-write").replace("e19-acct     RO        0       0             0   Enabled",
                                                 "e19-acct     RO        0       0             0   Disabled")
    assert disabled != fixture("accounts-write")
    assert "e19-acct" not in checked(_ShowAccounts(disabled), device)
    # enabled at the precheck, disabled after the write: refused
    access = _ShowAccounts(fixture("accounts-write"))
    exec_exos.plan_prechecks(access, SimpleNamespace(accounts=("E19-ACCT",)), dict(plan, prechecks=[]))
    access.text = disabled
    with pytest.raises(Rejected) as caught:
        exec_exos.fresh_logins(access, SimpleNamespace(accounts=("E19-ACCT",)), plan)
    assert caught.value.reason_codes == [aaa.LOGIN]
    # a change outside the management login path reads no account list
    netlogin = dict(plan, table="radius-server", key="netlogin-primary")
    assert exec_exos.fresh_logins(SimpleNamespace(query=lambda _c: LOGIN_OK, check_query=lambda _c: LOGIN_OK),
                                  device, netlogin) == "write, check"


def test_a_netlogin_radius_change_is_no_management_login_change():
    assert aaa.management_login("tacacs-server", "primary")
    assert aaa.management_login("radius-server", "mgmt-access-secondary")
    assert not aaa.management_login("radius-server", "netlogin-primary")
    assert not aaa.management_login("account", "svc-backup")


# Device fields hashed by the write_config enrollment binding before managed_accounts was added.
# The reference values came from the engine image of that version.
FROZEN_BINDING_FIELDS = {
    "accounts": ["admin", "netops-rw", "netops-ro"], "address": "192.0.2.1", "audit_policy": None,
    "check_address": None, "check_credential": "ro", "confirm_margin_seconds": 45, "credential": "rw",
    "firmware": "33.7.1.6", "fortiadc_https_port": 443, "fortiadc_https_sha256": None,
    "host_key_fingerprint": "SHA256:" + "A" * 43, "legacy_ssh": None, "name": "sw", "opt_in": [], "platform": "exos",
    "port": 22, "protected": {}, "protected_device": False, "safeguard_seconds": 180, "schema": None,
    "vault": "/etc/netops-admin/vault.json", "wlans": []}


def frozen_binding(accounts, firmware, config):
    """The binding value as the version before managed_accounts computed it, over the frozen device fields (the
    profile hashes are the current ones: they are part of every binding)."""
    import hashlib
    from netops_admin import admin_accounts, profiles
    hashes = {item.name: hashlib.sha256(item.read_bytes()).hexdigest() for _, _, _, item in profiles.profile_sources()
              if item.name.endswith(".json") and not item.name.startswith(("fabric-engine-", "ruckus-zoneflex-"))
              and item.name != "fortios-admin-trusthost.json"}
    value = {"protocol": "netops-enrollment/1", "device": FROZEN_BINDING_FIELDS,
             "accounts": admin_accounts.account_hash(accounts), "firmware": firmware, "profiles": hashes,
             "notify": None, "export_status_file": config.export_status_file}
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def test_an_empty_managed_list_keeps_the_enrollment_binding(tmp_path):
    import dataclasses
    from netops_admin import enrollment
    from netops_admin.config import load_config
    config = load_config(write_config(tmp_path))
    device = config.devices["sw"]
    assert config.notify is None
    empty = enrollment.binding(device, "fp", "33.7.1.6", config)
    # an enrollment certified before the field existed stays valid without managed accounts
    assert empty == frozen_binding("fp", "33.7.1.6", config)
    managed = dataclasses.replace(device, managed_accounts=("svc-backup",))
    assert enrollment.binding(managed, "fp", "33.7.1.6", config) != empty
