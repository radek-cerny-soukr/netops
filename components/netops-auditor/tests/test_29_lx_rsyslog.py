"""Remote logging evidence in captured rsyslog files and persisted Linux audits."""

import random
from pathlib import Path

import pytest

from netops_auditor import cli, engine, platforms, state
from netops_auditor.plugin_host import lx_layer
from netops_auditor.store import Store
from support import linux_fixtures as fx

LAYER = lx_layer("audit.l1_linux")
RULE = "linux.logging.no-remote"
MAIN = "/etc/rsyslog.conf"
DROP = "/etc/rsyslog.d/remote.conf"
FORWARD = "*.* @@192.0.2.50:514"
LOCAL = '*.* /var/log/local\ntemplate(name="local" type="string" string="status @office %msg%")'
INCLUDE = 'include(file="/etc/rsyslog.d/*.conf")'


def _file(text, path=MAIN):
    return "".join(f"{path}:{line}\n" for line in text.splitlines())


def _check(config, expected):
    items = fx.sources()
    items["rsyslog"]["text"] = config
    saved, statuses, report = _audit(items)
    if expected == "unknown":
        assert statuses[RULE]["status"] == engine.NOT_EVALUATED
        assert statuses[RULE]["reason"].startswith("unproven: rsyslog")
    else:
        assert statuses[RULE]["status"] == engine.EVALUATED
    assert [(hit["rule_id"], hit["object_key"], hit["evidence"]) for hit in saved] == (
        [(RULE, "rsyslog", {"state": "no-remote-target"})] if expected == "local" else [])
    failures, gaps = int(expected == "local"), int(expected == "unknown")
    assert report["outcomes"] == {"pass": 28 - failures - gaps, "fail": failures,
                                  "not_evaluated": gaps, "not_applicable": 0}
    assert report["score"] == (96.43 if failures else 100.0)


def _audit(items):
    items["unit-files"]["text"] += "apt-daily-upgrade.timer enabled enabled\n"
    tree = lx_layer("audit.l1_linux").parse(fx.snapshot_text(items))
    rules = engine.load_catalog("linux")
    context = platforms.AuditContext(fx.merged_intent(), None, False)
    findings, states = engine.evaluate(tree, "tenant", "host", rules, context=context)
    statuses = cli._rule_status("linux", rules, states, None, context)
    with Store(":memory:") as db:
        run = db.record_run("tenant", "host", "0" * 64, "file", "linux", findings, rule_status=statuses)
        saved = db.findings_for_run("tenant", run)
        statuses = db.rule_status_for_run("tenant", run)
    return saved, statuses, state.coverage(saved, statuses)


@pytest.mark.parametrize("line", [
    LOCAL,
    '*.* /var/log/local # @@log.example.org:514',
    '# ' + INCLUDE + '\n/* action(type="omfwd"\n target="192.0.2.50") */',
    r'template(name="local" type="string" string="escaped \" ) # @office :omrelp:")',
    "template(name='local' type='string' string='action(type=\"omfwd\")')",
    'template(\n name="local" type="string"\n string="line one\n*.* @@log.example.org:514\nline three")',
    'action(type="omfile" file="/var/log/local" template="status @office")',
    'action(type="omfile" file="/var/log/local" subtype="omfwd")',
    'if $msg contains "status @office" then /var/log/local',
    'module(load="omfwd")',
    'action(type="omfile" file="/var/log/local" name="omfwd")',
    'template(name="local" type="string" string="status @office")',
    'if $msg == \'action(type="omfwd")\' then stop',
    'module(load="builtin:omfile")',
    'template\n(name="test" type="string" string="omfwd")',
    'template(name="list" type="list") { constant\n(value="omfwd") }',
])
def test_local(line):
    _check(_file(line) + _file(FORWARD, DROP), "local")


@pytest.mark.parametrize("line", [
    FORWARD,
    "*.* @log.example.org",
    "*.* @@(o)[2001:db8::50]:514;Remote",
    "*.* :omrelp:192.0.2.50:514",
    "*.* /var/log/local\n& @@log.example.org:514",
    '*.* action(type="omfwd" target="192.0.2.50")',
    'action\n(\n type="omfwd" queue.type= "linkedList"\n target="192.0.2.50"\n)',
    ':msg, contains, "status @office" @@log.example.org:514',
    '*.* \\\n @@log.example.org:514',
    'action(\n target="192.0.2.50" # )\n type =\n "omfwd"\n)',
    'module(load="omrelp")\naction(TYPE="omrelp" TARGET="log.example.org" port="514")',
    "action(\nTYPE='omrelp'\n TARGET='log.example.org'\n)",
    'if $msg contains "#)" then action(type="omfwd" target="log.example.org")',
])
def test_forward(line):
    _check(_file(line), "remote")


@pytest.mark.parametrize("line", [
    INCLUDE,
    'include(file="/etc/rsyslog.d/*.conf" mode="optional")',
    'include(mode="optional" file="/etc/rsyslog.d/*.conf")',
    'include(\n mode="optional"\n file = "/etc/rsyslog.d/*.conf"\n)',
    'include\n(\n file="/etc/rsyslog.d/*.conf" /* ) */\n mode="optional")',
    '$IncludeConfig /etc/rsyslog.d/*.conf',
])
def test_include(line):
    _check(_file(line) + _file(FORWARD, DROP), "remote")


def test_include_selection_and_cycle():
    config = (_file(INCLUDE) + _file('include(file="/etc/rsyslog.conf")', DROP)
              + _file(FORWARD, DROP + ".disabled") + _file('action(', "/etc/rsyslog.d/.hidden.conf"))
    _check(config, "local")
    _check(config + _file(FORWARD, DROP), "remote")


@pytest.mark.parametrize("line", [
    'include(file=getenv("RULES"))',
    'include(file="/etc/rsyslog.d/$!name.conf")',
    'include(file="/etc/rsyslog.d/../other.conf")',
    'include(file="/etc/rsyslog.d/*.conf" file="/etc/rsyslog.d/other.conf")',
    'action(type=$!module target="192.0.2.50")',
    'action(type="omfwd" target=getenv("HOST"))',
    'action(type="omfwd" target="")',
    'action(type="omfwd")',
    'action(type="omfile" type="omfwd" target="192.0.2.50")',
    'action(type="omfwd" target="192.0.2.50"',
    'action(type="omfwd" target="192.0.2.50)',
    '*.* @@',
])
def test_unknown(line):
    _check(_file(line) + _file(FORWARD, DROP), "unknown")


def test_include_cannot_join_statements_across_files():
    _check(_file(INCLUDE + '\naction(type="omfwd"') + _file('target="192.0.2.50")', DROP), "unknown")


@pytest.mark.parametrize("remote,runtime,score", [
    (True, False, 100.0), (False, False, 96.43), (True, True, 96.43), (False, True, 92.86),
])
def test_persisted_score(remote, runtime, score):
    items = fx.sources()
    items["rsyslog"]["text"] = _file(LOCAL + ("\n" + FORWARD if remote else ""))
    expected = []
    if not remote:
        expected.append((RULE, "no-remote-target"))
    if runtime:
        items["timesync"]["text"] = ("SystemNTPServers=192.0.2.123\nFallbackNTPServers=\n"
                                     "RuntimeNTPServers=203.0.113.17\nServerName=203.0.113.17\n"
                                     "ServerAddress=203.0.113.17\n")
        expected.append(("linux.time.unexpected-server", "unexpected-server"))
    saved, _, report = _audit(items)
    assert sorted((item["rule_id"], item["evidence"]["state"]) for item in saved) == expected
    assert report["outcomes"] == {"pass": 28 - len(expected), "fail": len(expected),
                                  "not_evaluated": 0, "not_applicable": 0}
    assert report["score"] == score


ACTION = 'action(type="omfwd" target="192.0.2.50")'
BLOCK = 'if $programname == "x" then { action(type="omfile" file="/var/log/x") stop }'
ARRAY = 'action(type="omelasticsearch" server=["a","b"])'


@pytest.mark.parametrize("line", [
    "*.*;auth,authpriv.none;\\\n    cron.none    @@192.0.2.50:514",
    "*.=info;\\\n    cron.none    @@192.0.2.50:514",
    'if $programname == "app"\n   and $syslogseverity <= 4 then ' + ACTION,
    'if $programname == "app"\nthen ' + ACTION,
    'if $msg contains "then" then stop\nelse if $programname == "app" then ' + ACTION,
    'if $msg contains "x" then stop else if $programname == "app" then ' + ACTION,
    'action(type="omfwd" target=["192.0.2.50","192.0.2.51"] port="514" protocol="tcp")',
    ARRAY + "\n" + FORWARD,
    BLOCK + "\n" + FORWARD,
    'action(type="omfile" file="/var/log/x") ' + ACTION,
    'action(type="omfile" file=")") ' + INCLUDE + ' stop',
], ids=["continued", "exact-priority", "and", "then", "else-if", "inline-else-if", "targets",
        "other-array", "inline-stop", "two-actions", "inline-include"])
def test_forwarding_statements(line):
    _check(_file(line) + _file(FORWARD, DROP), "remote")


@pytest.mark.parametrize("line", [BLOCK, ARRAY, 'if $msg == "then"\nthen stop',
                                  "*.=info;\\\n    cron.none    -/var/log/messages"])
def test_local_statements(line):
    _check(_file(line), "local")


@pytest.mark.parametrize("line", [
    'if $msg == "x"\n and $syslogseverity <= 4', 'if $msg == "x" then', 'else if $msg',
    '*.=info;\\\n broken @@192.0.2.50', 'unknown ' + ACTION,
    'action(type="omfwd" target=[])', 'action(type="omfwd" target=["192.0.2.51",])',
    'action(type="omfwd" target=["192.0.2.51",""])', 'action(type=["omfwd"] target="192.0.2.50")',
    'include(file=["/etc/rsyslog.d/*.conf"])',
])
def test_incomplete_statements(line):
    _check(_file(line), "unknown")


@pytest.mark.parametrize("broken_first", [False, True])
def test_independent_included_evidence(broken_first):
    broken = _file('action(type=$!module)', "/etc/rsyslog.d/other.conf")
    valid = _file(FORWARD, DROP)
    _check(_file(INCLUDE) + broken, "unknown")
    _check(_file(INCLUDE) + (broken + valid if broken_first else valid + broken), "remote")
    _check(_file(INCLUDE + "\n" + FORWARD) + broken, "remote")


@pytest.mark.parametrize("line", ['action(type=$!module)\n' + INCLUDE, INCLUDE + '\naction(type=$!module)'])
def test_unresolved_command_does_not_hide_an_include(line):
    _check(_file(line) + _file(FORWARD, DROP), "remote")
    _check(_file(line) + _file(LOCAL, DROP), "unknown")


# Active lines from Debian 13's haproxy package, /etc/rsyslog.d/49-haproxy.conf.
HAPROXY = """$AddUnixListenSocket /var/lib/haproxy/dev/log
:programname, startswith, "haproxy" {
  /var/log/haproxy.log
  stop
}"""


@pytest.mark.parametrize("remote", [False, True])
def test_haproxy(remote):
    main = 'module(load="imuxsock")\n' + INCLUDE + ("\n" + FORWARD if remote else "")
    _check(_file(main) + _file(HAPROXY, "/etc/rsyslog.d/49-haproxy.conf"), "remote" if remote else "local")


@pytest.mark.parametrize("line", [
    'main_queue(queue.type="LinkedList" queue.size="50000")',
    'dyn_stats(name="counts")',
    'percentile_stats(name="latency" percentiles=["95","99"] windowsize="1000")',
    'set $.tag =\n "x;" & tolower($msg); reset $.tag = "y"; unset $.tag;',
    'foreach ($.item in $!items)\n do { continue }',
    'lookup_table(name="names" file="/tmp/names.json")\nreload_lookup_table("names", "fallback")',
    'ruleset(name="local") { stop }\n*.* call local',
    'ruleset(name="local") { }\ncall_indirect "local";',
    '*.* /var/log/local\n&~',
    'template(name="list" type="list") { constant(value="@here") property(name="msg") }',
    'if exists($!tag) and not ($msg == ["a","b"]) then { continue }',
    'set $.tag = `echo then; # } @office`;',
    'set $.value = -1 + (0x10 * 03) % 2; if $.value != 0 or $msg startswith_i "x" then continue',
    'set $.value = substring($msg, 0, 3); if $.value contains_i "a" then continue',
    'global(workDirectory="/var/spool/rsyslog")',
    'if $msg == "x" then { stop } else { continue }',
    'timezone(id="testzone" offset="+01:00")',
    'parser(name="custom" type="pmrfc3164")',
    '$RuleSet local\n*.* /var/log/local\n$RuleSet RSYSLOG_DefaultRuleset',
], ids=["queue", "dynamic", "percentile", "assignment", "foreach", "reload", "call", "indirect",
        "discard", "list", "expression", "backtick", "arithmetic", "substring", "global", "else",
        "timezone", "parser", "legacy-ruleset"])
def test_local_commands(line):
    _check(_file(line), "local")
    stops = line.endswith(("&~", "call local"))
    _check(_file(line + "\n" + FORWARD), "local" if stops else "remote")


@pytest.mark.parametrize("prefix", ['*.*', ':programname, isequal, "app"', 'foreach ($.x in $!items) do'])
def test_filtered_block(prefix):
    _check(_file(prefix + ' {\n  ' + ACTION + '\n}'), "remote")
    _check(_file(prefix + '\n{\n  /var/log/local\n  stop\n}'), "local")


@pytest.mark.parametrize("line", [
    'action(type="omfwd" target=`echo $HOST`)',
    'action(type="omfwd" target=`cat /tmp/target`)',
    '*.*@@192.0.2.50:514',
    'if $msg contains "x" then {\n *.* @@192.0.2.50:514\n}',
    'if $msg == "x" then stop else\n' + ACTION,
    'if $msg == "x" then continue &' + ACTION,
    'act\\\n ion(type="omf\\\n wd" target="192.0.2.50")',
    'set $.x = "a;"; ' + ACTION,
    'foreach ($.item in $!items) do ' + ACTION,
    'if ($msg == "yes") then { continue } else ' + ACTION,
    '*.* /var/log/local\n&@@192.0.2.50:514',
    'action(type="omfile" file="/var/log/local")/* comment */' + ACTION,
])
def test_action_boundaries(line):
    _check(_file(line), "remote")


REMOTE_RULE = 'ruleset(name="remote") { ' + ACTION + ' }'


@pytest.mark.parametrize("use", [
    '*.* call remote', 'call_indirect "remote";', 'ruleset(name="relay") { call remote }\ncall relay',
    '$DefaultRuleset remote',
    'module(load="imtcp")\ninput(type="imtcp" port="1514" ruleset="remote")',
])
def test_ruleset_reference(use):
    _check(_file(REMOTE_RULE + "\n" + use), "remote")


def test_ruleset_cycles_and_unresolved_names():
    cycle = 'ruleset(name="one") { call two } ruleset(name="two") { call one }\ncall one'
    _check(_file(cycle), "local")
    _check(_file(cycle.replace("call one }", "call one " + ACTION + " }")), "remote")
    _check(_file('ruleset(name=$!dynamic) { ' + ACTION + ' }'), "unknown")
    _check(_file('ruleset(name="one") { call missing }\n*.* /var/log/local'), "local")
    _check(_file(REMOTE_RULE + '\ncall_indirect $!route;'), "unknown")
    _check(_file(REMOTE_RULE + '\ncall_indirect "rem" & "ote";'), "unknown")


def test_ruleset_scope():
    _check(_file(REMOTE_RULE + "\n*.* /var/log/local"), "local")
    _check(_file(INCLUDE + "\ncall remote") + _file(REMOTE_RULE, DROP), "remote")
    nested = _file('ruleset(name="remote") {\n' + INCLUDE + '\n}')
    _check(nested + _file(FORWARD, DROP), "local")
    _check(nested + _file("call remote") + _file(FORWARD, DROP), "remote")


@pytest.mark.parametrize("line", [
    'action(type="omfwd"))', 'include(file=getenv("RULES")) }', 'future @log.example.org', 'future :omrelp:192.0.2.50:514',
    'call missing', 'call_indirect $!route;', 'future ' + FORWARD, 'future(type="omfwd")',
    'future ' + INCLUDE, 'future call missing', 'action(type=$!module)',
])
def test_possible_forwarding(line):
    _check(_file(line), "unknown")
    _check(_file(line + "\n" + FORWARD), "remote")
    _check(_file(FORWARD + "\n" + line), "remote")


@pytest.mark.parametrize("line", [
    # Unsupported or deprecated syntax must not suppress separate evidence.
    '!app\n+host\n*.* /var/log/local\n!*\n+*',
    '*.emerg root', '*.emerg root,admin', 'ratelimit(name="limit" interval="10" burst="4")',
    'future(key="call")', 'future(key="@log.example.org")',
    'future(foo="status @office")', 'future local command', 'action(type="omfile") nonsense',
])
def test_bounded_local_syntax(line):
    _check(_file(line), "local")
    _check(_file(line + "\n" + FORWARD), "remote")


@pytest.mark.parametrize("start", ['/*', 'template(string="', 'set $.tag = `echo ', 'action(',
                                    'if $msg == "x" then {', 'ruleset(name="unfinished") {'])
def test_unclosed_scope(start):
    _check(_file(start + "\n" + FORWARD), "unknown")
    _check(_file(FORWARD + "\n" + start), "remote")


# Active package defaults, with inline comments removed and horizontal whitespace normalized.
DEBIAN_11 = r"""module(load="imuxsock")
module(load="imklog")
$ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat
$FileOwner root
$FileGroup adm
$FileCreateMode 0640
$DirCreateMode 0755
$Umask 0022
$WorkDirectory /var/spool/rsyslog
$IncludeConfig /etc/rsyslog.d/*.conf
auth,authpriv.* /var/log/auth.log
*.*;auth,authpriv.none -/var/log/syslog
daemon.* -/var/log/daemon.log
kern.* -/var/log/kern.log
lpr.* -/var/log/lpr.log
mail.* -/var/log/mail.log
user.* -/var/log/user.log
mail.info -/var/log/mail.info
mail.warn -/var/log/mail.warn
mail.err /var/log/mail.err
*.=debug;\
    auth,authpriv.none;\
    mail.none -/var/log/debug
*.=info;*.=notice;*.=warn;\
    auth,authpriv.none;\
    cron,daemon.none;\
    mail.none -/var/log/messages
*.emerg :omusrmsg:*"""
DEBIAN_12_13 = r"""module(load="imuxsock")
module(load="imklog")
$FileOwner root
$FileGroup adm
$FileCreateMode 0640
$DirCreateMode 0755
$Umask 0022
$WorkDirectory /var/spool/rsyslog
$IncludeConfig /etc/rsyslog.d/*.conf
*.*;auth,authpriv.none -/var/log/syslog
auth,authpriv.* /var/log/auth.log
cron.* -/var/log/cron.log
kern.* -/var/log/kern.log
mail.* -/var/log/mail.log
user.* -/var/log/user.log
*.emerg :omusrmsg:*"""
UBUNTU = r"""module(load="imuxsock")
module(load="imklog" permitnonkernelfacility="on")
$RepeatedMsgReduction on
$FileOwner syslog
$FileGroup adm
$FileCreateMode 0640
$DirCreateMode 0755
$Umask 0022
$PrivDropToUser syslog
$PrivDropToGroup syslog
$WorkDirectory /var/spool/rsyslog
$IncludeConfig /etc/rsyslog.d/*.conf"""
UBUNTU_DROP = r"""auth,authpriv.* /var/log/auth.log
*.*;auth,authpriv.none -/var/log/syslog
kern.* -/var/log/kern.log
mail.* -/var/log/mail.log
mail.err /var/log/mail.err
*.emerg :omusrmsg:*"""
FEDORA = r"""global(workDirectory="/var/lib/rsyslog")
module(load="builtin:omfile" Template="RSYSLOG_TraditionalFileFormat")
module(load="imuxsock"
    SysSock.Use="off")
module(load="imjournal"
    FileCreateMode="0600"
    UsePid="system"
    StateFile="imjournal.state")
include(file="/etc/rsyslog.d/*.conf" mode="optional")
*.info;mail.none;authpriv.none;cron.none /var/log/messages
authpriv.* /var/log/secure
mail.* -/var/log/maillog
cron.* /var/log/cron
*.emerg :omusrmsg:*
uucp,news.crit /var/log/spooler
local7.* /var/log/boot.log"""


@pytest.mark.parametrize("main,drop", [
    (DEBIAN_11, ""), (DEBIAN_12_13, ""), (DEBIAN_12_13, ""), (UBUNTU, UBUNTU_DROP), (FEDORA, ""),
], ids=["debian11", "debian12", "debian13", "ubuntu", "fedora"])
def test_package_defaults(main, drop):
    config = _file(main) + _file(drop, "/etc/rsyslog.d/50-default.conf")
    _check(config, "local")
    _check(config + _file(FORWARD, DROP), "remote")


def _manual_cases():
    """Each case is a complete file set, also usable by a loopback rsyslogd."""
    for flag in ("on", "off", "ON", "yes", "1", "true", "no", "0", ""):
        yield {MAIN: ACTION[:-1] + f' config.enabled="{flag}")'}
    for flag in ("on", "off"):
        enabled = f' config.enabled="{flag}")'
        yield {MAIN: INCLUDE[:-1] + enabled, DROP: FORWARD}
        yield {MAIN: REMOTE_RULE + '\nmodule(load="imtcp")\ninput(type="imtcp" port="1515")\n'
               + 'input(type="imtcp" port="1514" ruleset="remote"' + enabled}
        fallback = 'ruleset(name="remote") { continue }\n' if flag == "off" else ""
        yield {MAIN: 'ruleset(name="remote"' + enabled + ' { ' + ACTION + ' }\n' + fallback + 'call remote'}
        for module in ('impstats" interval="1', 'immark" interval="1" use.syslogcall="off" use.markflag="off',
                       'imklog" logpath="/tmp/kernel'):
            yield {MAIN: f'module(load="{module}" ruleset="remote"' + enabled + '\n' + REMOTE_RULE}
    for stop in ("stop", "*.* ~", "*.* /tmp/log\n& stop", "*.* /tmp/log\n&~", "*.* { stop }",
                 "mail.* stop", "mail.* /tmp/log\n&~", 'if $msg contains "absent" then { stop }',
                 "ruleset(name=\"endhere\") { stop }\ncall endhere"):
        yield {MAIN: stop + "\n" + FORWARD}
    yield {MAIN: 'ruleset(name="endhere") { stop }\nmail.* call endhere\n' + FORWARD}
    yield {MAIN: 'ruleset(name="endhere") { stop }\n*.* call endhere\n' + FORWARD}
    yield {MAIN: 'ruleset(name="endhere") { stop }\ncall_indirect "endhere";\n' + FORWARD}
    yield {MAIN: "mail.* { stop }\n" + FORWARD}
    yield {MAIN: "*.* /tmp/log\n&~\n" + REMOTE_RULE + '\n$DefaultRuleset remote'}
    yield {MAIN: "stop\n" + INCLUDE, DROP: REMOTE_RULE + '\n$DefaultRuleset remote'}
    yield {MAIN: INCLUDE + "\n" + FORWARD, DROP: "stop"}
    yield {MAIN: INCLUDE + "\n" + FORWARD, DROP: "mail.* stop"}
    for selector in ("*.info,mail.none ", "*.info,mail.none", "*.info; ", "user,mail.info ", "*.info;mail.none "):
        yield {MAIN: selector + FORWARD[4:]}
    yield {MAIN: 'ruleset(name="local") { action(type="omfile" file="/tmp/log") }\n$DefaultRuleset local\n' + FORWARD}
    yield {MAIN: REMOTE_RULE + "\n$DefaultRuleset remote"}
    yield {MAIN: REMOTE_RULE + "\n$DefaultRuleset remote\n$DefaultRuleset RSYSLOG_DefaultRuleset"}
    for switch in ("", "$RuleSet RSYSLOG_DefaultRuleset\n"):
        yield {MAIN: INCLUDE, DROP: switch + FORWARD, "/etc/rsyslog.d/10.conf": "$RuleSet archive\n*.* /tmp/log"}
        yield {MAIN: INCLUDE + "\n" + switch + FORWARD, DROP: "$RuleSet archive\n*.* /tmp/log"}
    for pattern in ("*", "*/", "*/" + "*.conf", "*.conf", "sub/", ""):
        yield {MAIN: "$IncludeConfig /etc/rsyslog.d/" + pattern, "/etc/rsyslog.d/sub/20.conf": FORWARD}
    yield {MAIN: "$ModLoad imfile\n$InputFileName /tmp/files/*.log\n$InputFileTag apache:\n"
           "$InputRunFileMonitor\n" + FORWARD + "\n/* local */\n*.* /tmp/log"}
    for action in (ACTION, 'action(type="omfile" file="/tmp/log")'):
        yield {MAIN: action[:-1] + '\n  queue.type = "LinkedList"\n  action.resumeRetryCount = "-1")'}
    yield {MAIN: 'template(name="notice" type="string" string="status @office %msg%")'}
    yield {MAIN: '# continued comment \\\n' + FORWARD}
    yield {MAIN: 'include(mode="optional" file="/etc/rsyslog.d/*.conf")', DROP: FORWARD}
    yield {MAIN: 'ruleset(name="remote") {\n' + INCLUDE + '\n}\ncall remote', DROP: ACTION}
    yield {MAIN: 'ruleset(name="remote") {\n' + INCLUDE + '\n}\n' + INCLUDE, DROP: ACTION}
    yield {MAIN: "$IncludeConfig /etc/rsyslog.d", DROP: FORWARD}
    yield {MAIN: "$IncludeConfig /etc/rsyslog.d/*", "/etc/rsyslog.d/.skip/10.conf": FORWARD}
    yield {MAIN: "$IncludeConfig /etc/rsyslog.d/*", "/etc/rsyslog.d/10/sub/20.conf": "stop", DROP: FORWARD}
    yield {MAIN: '$RuleSet archive\n' + INCLUDE + '\n' + FORWARD, DROP: '$RuleSet RSYSLOG_DefaultRuleset'}
    yield {MAIN: 'ruleset(name="local") { stop }\n$DefaultRuleset local\n'
           '$RuleSet RSYSLOG_DefaultRuleset\n' + FORWARD}
    yield {MAIN: REMOTE_RULE + '\n$DefaultRuleset remote\n$RuleSet RSYSLOG_DefaultRuleset\nstop'}
    yield {MAIN: 'ruleset(name="remote"\n queue.type = "LinkedList") { ' + ACTION + ' }\ncall remote'}
    yield {MAIN: "mail.* /tmp/log\n& stop\n" + FORWARD}
    yield {MAIN: "user.info {\n" + INCLUDE + "\n}", DROP: ACTION}
    yield {MAIN: 'if $msg contains "absent" then {\n' + INCLUDE + '\n}\n' + FORWARD, DROP: "stop"}
    yield {MAIN: 'ruleset(name="remote") { stop ' + ACTION + ' }\ncall remote'}
    yield {MAIN: 'ruleset(name="remote") { stop }\ncall remote\n' + ACTION}


def _generated_cases():
    choose = random.Random(82504).choice
    seen = set()
    while len(seen) < 320:
        action = choose([ACTION, ACTION[:-1] + ' config.enabled="off")', ACTION.replace("omfwd", "omf\\\n wd"),
                         ACTION[:-1] + '\n queue.type = "LinkedList")', 'action(type="omfile" file="/tmp/log")'])
        body = choose([action, '*.* ' + action, 'if $msg contains "probe" then { ' + action + ' stop }',
                       'user.info { ' + action + ' }', '*.info,mail.none ' + action,
                       '*.* \\\n  ' + (ACTION if '\n' in action else action), ':msg, contains, "probe" ' + action])
        body = choose(["", "stop\n", "mail.* stop\n", "mail.* /tmp/log\n&~\n", "*.* /tmp/log\n& stop\n",
                       'if $msg contains "absent" then stop\n']) + body
        body = choose([body, 'ruleset(name="relay") {\n' + body + '\n}\ncall relay',
                       'ruleset(name="unused") {\n' + body + '\n}',
                       'ruleset(name="relay") {\n' + body + '\n}\n$DefaultRuleset relay'])
        prefix = choose(["# local\n", "/* block\n comment */\n", "$FileCreateMode 0644\n",
                         "/* " + FORWARD + " */\n", "user.info /tmp/log\n"])
        include = choose([INCLUDE, '$IncludeConfig /etc/rsyslog.d/*.conf',
                          'include(mode="optional" file="/etc/rsyslog.d/*.conf")',
                          INCLUDE[:-1] + ' config.enabled="off")'])
        if choose([True, True, False]):
            files = {MAIN: prefix + include, DROP: body,
                     "/etc/rsyslog.d/01.conf": choose(["$RuleSet archive\n*.* /tmp/log", "*.* /tmp/log",
                                                       "mail.* stop", "/* before */", "stop"])}
        else:
            files = {MAIN: prefix + body}
        key = tuple(files.items())
        if key not in seen:
            seen.add(key)
            yield files


def _continuation_cases():
    comment = "# disabled \\"
    for prefix in (comment, comment + "\n" + comment, comment + "\n", comment + " ",
                   "  " + comment, "*.* /tmp/log \\\n# local", "*.* /tmp/log \\\n"):
        yield {MAIN: prefix + "\n" + FORWARD}
    yield {MAIN: INCLUDE, "/etc/rsyslog.d/10.conf": comment, DROP: FORWARD}
    yield {MAIN: FORWARD}
    yield {MAIN: "# " + FORWARD}
    yield {MAIN: comment + "\ncontinued \\\n" + FORWARD}
    yield {MAIN: comment + "\n  \t\n" + FORWARD}


def _block_comment_cases():
    """Commented lines around the delimiters of block comments."""
    for text in ("/*\n# text \\\n*/\n" + FORWARD, "/*\n# text */\n" + FORWARD,
                 "/* one */\n/*\n# text \\\n*/\n" + FORWARD + "\n/* two\n*/",
                 "/*\n# text \\\n" + FORWARD + "\n*/", "/*\n# text \\\n\n" + FORWARD + "\n*/",
                 "# text /*\n" + FORWARD, "# text */\n" + FORWARD, "# text \\\n*/\n" + FORWARD,
                 "# text */ \\\n" + FORWARD, "/*\n# text *\\\n/\n" + FORWARD,
                 "/*\n# one \\\n# two \\\n  */ \\\n\n" + FORWARD, "/*\ntext \\\n# more */\n" + FORWARD,
                 "*.* /tmp/log \\\n# text */\n" + FORWARD, ACTION.replace(" target", "\n/*\n# text */\ntarget")):
        yield {MAIN: text}


def _text_after_block_cases():
    """The end of a block comment and further text on one commented line. Only the daemon sees that text."""
    for text in ("/*\n# text */ " + ACTION, "/*\n# text */ \\\n" + ACTION, "/*\n# text */ /* more\n" + FORWARD + "\n*/",
                 "/*\n# text */ stop\n" + FORWARD, "/*\n# text */ # more\n" + FORWARD):
        yield {MAIN: text}


# rsyslogd reads the bytes of these comments and does not validate them.
ENCODED = "# P\u0159\u00edklad \u017elu\u0165 heslo"


def _encoded_cases():
    for encoding in ("iso-8859-2", "cp1250"):
        for tail in ("", " \\", " \\\n" + ENCODED, "\n  " + ENCODED + " \\ \t\n"):
            yield encoding, {MAIN: ENCODED + tail + "\n" + FORWARD}


def _capture(files):
    return "".join(_file(text, path) for path, text in files.items())


DELIVERY_CASES = (list(_manual_cases()), list(_generated_cases()), list(_continuation_cases()),
                  list(_block_comment_cases()))


@pytest.fixture(scope="module")
def recorded_delivery():
    # One bit per case, in generator order. The regular test suite needs no daemon.
    recorded = Path(__file__).with_suffix(".txt").read_text(encoding="ascii").splitlines()
    assert list(map(len, recorded)) == list(map(len, DELIVERY_CASES))
    assert set("".join(recorded)) == {"0", "1"}
    return recorded


@pytest.mark.parametrize("group,index", [(g, i) for g, cases in enumerate(DELIVERY_CASES)
                                          for i in range(len(cases))])
def test_recorded_delivery(group, index, recorded_delivery, tmp_path):
    files = DELIVERY_CASES[group][index]
    expected = "remote" if recorded_delivery[group][index] == "1" else "local"
    _check(_capture(files), expected)
    if group in (2, 3):
        _store(tmp_path, files)
        _check(_collect(tmp_path, LAYER.SOURCES["rsyslog"][0]), expected)


def _store(root, files, encoding="utf-8"):
    (root / "etc/rsyslog.d").mkdir(parents=True)
    for path, text in files.items():
        (root / path[1:]).write_bytes((text + "\n").encode(encoding))


def _collect(root, command=None):
    rc, stdout, stderr = fx.run_rsyslog(root, command)
    assert (rc, stderr) == (0, b"")
    block, marker = LAYER.collected_block("rsyslog", rc, "none", stdout)
    assert not marker
    return block.partition("\n")[2]


def test_continued_comment_in_new_and_legacy_collection(tmp_path):
    _store(tmp_path, {MAIN: "# disabled \\\n" + FORWARD})
    legacy = _collect(tmp_path, "grep -rsHv -e '^[[:space:]]*#' -e '^[[:space:]]*$' /etc/rsyslog.conf /etc/rsyslog.d")
    assert legacy == _file(FORWARD)
    _check(legacy, "remote")
    current = _collect(tmp_path, LAYER.SOURCES["rsyslog"][0])
    _check(current, "local")
    assert current == _file("#\\\n#")


@pytest.mark.parametrize("files", DELIVERY_CASES[2] + DELIVERY_CASES[3] + list(_text_after_block_cases()))
def test_command_and_import_keep_the_same_lines(tmp_path, files):
    _store(tmp_path, files)
    collected = _collect(tmp_path, LAYER.SOURCES["rsyslog"][0])
    imported = LAYER.redact("rsyslog", _capture(files))
    # grep reads a directory in its stored order.
    by_file = [sorted(text.splitlines(), key=lambda line: line.partition(":")[0]) for text in (collected, imported)]
    assert by_file[0] == by_file[1]
    assert LAYER.redact("rsyslog", collected) == collected
    assert not any(word in collected for word in ("disabled", "continued", "# text", "# one", "# two", "# more"))


def test_command_and_import_agree_on_generated_comments(tmp_path):
    pick = random.Random(1030)
    parts = ["#", "*", "/", "*/", "/*", "\\", " ", "\t", "x", "", "\u017e", '"', "'", ":"]
    text = "\n".join("".join(pick.choices(parts, k=pick.randrange(7))) + pick.choice(["", "\\", "\\ "])
                     for _ in range(4000))
    _store(tmp_path, {MAIN: text})
    collected = _collect(tmp_path, LAYER.SOURCES["rsyslog"][0])
    assert collected == LAYER.redact("rsyslog", _file(text)) == LAYER.redact("rsyslog", collected)


@pytest.mark.parametrize("files", list(_text_after_block_cases()))
def test_text_after_a_block_comment_on_a_commented_line(files, tmp_path):
    # rsyslogd runs that text, but it may as well belong to a line comment: it is not kept and gives no verdict.
    _store(tmp_path, files)
    _check(_collect(tmp_path, LAYER.SOURCES["rsyslog"][0]), "unknown")
    _check(_capture(files), "unknown")
    _check(_file(FORWARD) + _capture(files), "remote")


@pytest.mark.parametrize("index,encoding,files", [(i, *case) for i, case in enumerate(_encoded_cases())])
def test_comment_in_another_encoding(tmp_path, index, encoding, files):
    _store(tmp_path, files, encoding)
    collected = _collect(tmp_path, LAYER.SOURCES["rsyslog"][0])
    assert "heslo" not in collected
    # Delivery by rsyslogd 8.2504 in the order of _encoded_cases().
    _check(collected, "remote" if "10111011"[index] == "1" else "local")


def test_exit_statuses_of_the_command(tmp_path):
    command = LAYER.SOURCES["rsyslog"][0]
    assert fx.run_rsyslog(tmp_path, command)[:2] == (2, b"")
    (tmp_path / "etc/rsyslog.d").mkdir(parents=True)
    (tmp_path / "etc/rsyslog.conf").write_text("")
    assert fx.run_rsyslog(tmp_path, command)[:2] == (1, b"")
    (tmp_path / "etc/rsyslog.conf").write_text("# local\n")
    assert fx.run_rsyslog(tmp_path, command)[:2] == (0, b"/etc/rsyslog.conf\0# local\n")


@pytest.mark.parametrize("line", [
    ACTION.replace("(", "(\\\n "),
    ACTION.replace(" target", " \\\n target"),
    ACTION.replace("omfwd", "omf\\\n wd"),
    ACTION.replace(" target", "\n target").replace(")", "\\\n)"),
    ACTION.replace(" target", " \\\n /* \n */ target"),
    ACTION.replace(" target", "\n/* \\\nabc\n*/ target"),
    ACTION.replace(" target", "\n# comment\n target"),
    'template(name="example" type="string" string="start\\\nmore\nend")\n' + FORWARD,
])
def test_valid_object_continuations(tmp_path, line):
    _store(tmp_path, {MAIN: line})
    _check(_collect(tmp_path), "remote")


@pytest.mark.parametrize("line", [
    ACTION.replace("(", "(\\\n ").replace(" target", "\n target"),
    ACTION.replace("omfwd", "omf\\\nwd").replace(" target", "\n target"),
    ACTION.replace(" target", " \\\n target").replace(")", "\n)"),
    ACTION.replace(" target", " \\\n\n target"),
    ACTION.replace(" target", "\n# comment \\\n\n target"),
    ACTION.replace(" target", "\n# disabled \\\n config.enabled=\"off\"\n target"),
    ACTION.replace(" target", "\n/*\n# text \\\n*/\n target"),
    ACTION.replace(" target", " \\\n# comment\n target"),
    "*.* \\\n " + ACTION.replace(" target", "\n target"),
    "action\\\n\n" + ACTION[6:],
    'if (\\\n 1 == 1\n) then ' + ACTION,
    'action(\\\n type="omfile"\n file="/tmp/local")\n' + FORWARD,
    'template(name="example" type="string" string="start\\\nmore"\n)\n' + FORWARD,
])
def test_continued_line_ends_inside_object(tmp_path, line):
    # The daemon rejected these files and did not forward even to a subsequent remote action.
    _store(tmp_path, {MAIN: line})
    _check(_collect(tmp_path), "unknown")


TEMPLATE_START = 'template(name="example" type="string" string="start'


@pytest.mark.parametrize("line", [
    TEMPLATE_START + '\n# part\nend")\n' + FORWARD,
    TEMPLATE_START + '\n# part")\n' + FORWARD,
    TEMPLATE_START + '\n# part") stop\n' + FORWARD,
    TEMPLATE_START + '\n# part") ' + ACTION,
    TEMPLATE_START + '\n# part\n' + FORWARD + '\nend")',
    TEMPLATE_START + '\\\n# part")\n' + FORWARD,
    TEMPLATE_START + '\n# part \\\nend")\n' + FORWARD,
    TEMPLATE_START.replace('"', "'") + "\n  # part')\n" + FORWARD,
    ACTION[:-1] + ' name="start\n# part")',
    ACTION[:-1] + ' name="start\n# part\nend")',
    ACTION[:-1] + ' name="start\\\n# part\nend")',
])
def test_hash_in_multiline_string_can_hide_a_closing_quote(tmp_path, line):
    _store(tmp_path, {MAIN: line})
    collected = _collect(tmp_path)
    assert "part" not in collected
    _check(collected, "unknown")
    _check(_capture({MAIN: line}), "unknown")


@pytest.mark.parametrize("drop", [
    'action(\\\n type="omfile"\n file="/tmp/local")',
    '*.* {\naction(\\\n type="omfile"\n file="/tmp/local")\n}',
    TEMPLATE_START + '\n# text") stop',
    TEMPLATE_START + '\n# part\nend")',
])
def test_interrupted_include_can_prevent_later_forwarding(tmp_path, drop):
    _store(tmp_path, {MAIN: INCLUDE + "\n" + FORWARD, DROP: drop})
    _check(_collect(tmp_path), "unknown")
    _check(_file(FORWARD + "\n" + INCLUDE) + _file(drop, DROP), "remote")


def test_unresolved_enablement_and_conflicting_file_names():
    _check(_file(ACTION[:-1] + ' config.enabled=`cat /tmp/flag`)'), "unknown")
    for first, second in [(DROP, DROP + "/nested"), (DROP + "/nested", DROP)]:
        _check(_file(INCLUDE) + _file(FORWARD, first) + _file("stop", second), "unknown")


def test_excessive_include_expansion():
    # A small capture with a much larger expanded script must not yield a verdict.
    config = _file((INCLUDE + "\n") * 40) + _file("continue\n" * 300, DROP)
    _check(config, "unknown")


@pytest.mark.parametrize("start,middle,end,body", [
    ("if $programname == 'x' ", "or $programname == 'test'", " then", " " + ACTION),
    ("set $.x = ", "1 + 2", ";", "\n" + FORWARD),
    ("unset ", "$.x", ";", "\n" + FORWARD),
    ("foreach ($.x in ", "$!items)", " do", " { continue }\n" + FORWARD),
    ('ruleset(name="relay") { continue }\ncall_indirect ', '"relay"', ";", "\n" + FORWARD),
])
def test_expression_continuation(tmp_path, start, middle, end, body):
    # The preprocessor inserts a line number after the join. It cannot interrupt the expression.
    joined = start + "\\\n  " + middle
    broken = joined + "\n" + end + body
    _store(tmp_path, {MAIN: broken})
    _check(_collect(tmp_path), "unknown")
    _check(_file(broken), "unknown")
    _check(_file(INCLUDE + "\n" + FORWARD) + _file(broken, DROP), "unknown")
    _check(_file(joined + end + body), "remote")
    _check(_file(start + middle + "\\\n" + end + body), "remote")
    if end == ";":
        _check(_file(start + middle + end + "\\\n continue" + body), "remote")
    else:
        _check(_file(joined + end + "\n" + body), "remote")
        _check(_file(start + middle + end + " \\\n" + body), "remote")


def test_foreach_requires_parentheses():
    _check(_file("foreach $.x in \\\n $!items do { continue }\n" + FORWARD), "unknown")


@pytest.mark.parametrize("encoding", ["utf-8", "cp1250"])
def test_ansible_backup_comment(tmp_path, encoding):
    backup = "/etc/rsyslog.d/50-remote.conf.1234.2026-12-28@10:15:30~"
    _store(tmp_path, {MAIN: INCLUDE, DROP: LOCAL, backup: " # discarded \u017e \\\nmore\n" + FORWARD}, encoding)
    collected = _collect(tmp_path)
    assert "discarded" not in collected and "more" not in collected
    assert "\0" not in collected
    assert LAYER.redact("rsyslog", collected) == collected
    _check(collected, "local")
    _check(collected.replace("*.conf", "*"), "remote")


@pytest.mark.parametrize("name", ["a:b.conf", "a%3A:b.conf", "a\nb.conf"])
def test_unambiguous_include_names(tmp_path, name):
    path = "/etc/rsyslog.d/" + name
    # The literal percent escape is a different file and must not be loaded.
    _store(tmp_path, {MAIN: INCLUDE, path: "# discarded\n" + FORWARD, "/etc/rsyslog.d/a%3Ab.conf": "stop"})
    collected = _collect(tmp_path)
    assert "discarded" not in collected and "\0" not in collected
    _check(collected.replace("*.conf", "a%3Ab.conf"), "local")
    _check(collected.replace("*.conf", name.replace("\n", "?")), "remote")
