"""Bound malformed device input before a regex can monopolize the Helper.

The alarm interrupts even CPython re holding the GIL. The matrix discovers regex
literals and composed constants in all text parser modules, including patterns
passed through matches()/lines(), rather than maintaining a regex allowlist.
"""
import ast
from contextlib import contextmanager
from pathlib import Path
import re
import signal

from netops_helper import plugin_host, tables, wifi_parse


@contextmanager
def deadline(label, seconds=60):
    # A hard stop with a large reserve, not a speed budget: the inputs below make a non-linear pattern run for
    # minutes on any machine, a linear one needs milliseconds.
    def expired(*_):
        raise AssertionError(f'parser exceeded {seconds}s: {label}')
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def test_review_reproductions_are_bounded_and_report_unparsed():
    with deadline('Wi-Fi missing colon'):
        result = wifi_parse.summarize('wifi_ap_status', 'WTP: X 0-192.0.2.4:5246\n' + ' ' * 19999 + 'x\n')
        assert result['unparsed_count'] == 1
    with deadline('Junos LACP missing mux'):
        result = tables.parse('juniper_junos_els', 'lag', 'lacp_interfaces',
                              'Aggregated interface: ae0\n'
                              '    LACP protocol:        Receive State  Transmit State          Mux State\n'
                              '      ge-0/0/0 Current' + ' ' * 19900 + 'x\n')
        assert result['status'] == 'unparsed' and len(result['unparsed']) == 1
    with deadline('Junos route invalid age'):
        result = tables.parse('juniper_junos_els', 'route', 'route_table',
                              '192.0.2.0/24 *[Direct/0] ' + '1' * 19900 + 'x\n')
        assert result['status'] == 'unparsed' and len(result['unparsed']) == 1


def parser_patterns():
    from netops_core.plugins.ar import read as ar_read
    from netops_core.plugins.cs import read as cs_read
    from netops_core.plugins.ju import read as ju_read
    from netops_core.plugins.ft import read as ft_read

    directory = Path(tables.__file__).parent
    # The Fortinet parsers that left the Helper (wifi_rest, fortiextender, the FortiGate triages and managed switch
    # parsers) are scanned in the plugin, where they live now; every listed file must exist.
    plugin = Path(ft_read.__file__).parent
    # The Extreme read parsers (log_exos, switch_mlag_exos) are scanned in the P/xt read layer.
    extreme = Path(plugin_host.xt_layer('read.log_exos').__file__).parent
    # fhrp, log_cisco, log_exos and fortiextender hold parsers moved out of triage_health.
    listed = ({directory / name for name in ('tables.py', 'normalization.py', 'wifi_parse.py',
                                             'page_metadata.py', 'ip_interfaces.py')} |
              {Path(cs_read.__file__).parent / name for name in
               ('fhrp.py', 'log_cisco.py', 'switch_vpc.py', 'tables.py', 'hfam.py', 'hdiag.py', 'hport.py', 'hwifi.py')} |
              {Path(read.__file__).parent / name for read in (ar_read, ju_read)
               for name in ('hcfg.py', 'hdiag.py', 'hport.py', 'htab.py')} |
              {Path(ar_read.__file__).parent / name for name in
               ('switch_mlag_eos.py', 'switch_mlag_eos_interfaces.py')} |
              {extreme / name for name in ('log_exos.py', 'switch_mlag_exos.py')} |
              {plugin / name for name in ('wifi_rest.py', 'fortiextender.py', 'triage_slb.py', 'triage_vpn.py',
                                          'switch_managed.py', 'switch_mclag.py')})
    assert all(path.is_file() for path in listed), sorted(str(path) for path in listed if not path.is_file())
    paths = sorted(listed | set(directory.glob('triage_*.py')) | set(directory.glob('switch_*.py')))
    for path in paths:
        tree = ast.parse(path.read_text())
        constants = {}

        def value(node):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return node.value
            if isinstance(node, ast.Name) and node.id in constants:
                return constants[node.id]
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                return value(node.left) + value(node.right)
            raise ValueError

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                try:
                    literal = value(node.value)
                except ValueError:
                    continue
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        constants[target.id] = literal
        found = set()
        # Every string literal covers tuple/dict-based heading and field patterns;
        # composed strings cover e.g. MAC patterns and the pager expression.
        for node in ast.walk(tree):
            try:
                literal = value(node)
            except ValueError:
                continue
            if not literal or '\n' in literal or len(literal) > 1500:
                continue
            try:
                pattern = re.compile(literal)
            except re.error:
                continue  # fragments are exercised as part of composed patterns
            if literal not in found:
                found.add(literal)
                yield path.name, node.lineno, pattern


def pathological_inputs():
    for size in (128, 1000, 5000, 20000, 100000):
        for pump in (' ', '\t', '1', 'a', ':', '1:', 'a ', '1 ', 'a.', 'a,', '()', '"'):
            repeated = (pump * (size // len(pump) + 1))[:size - 1]
            yield repeated + '!'
        for prefix in ('ge-0/0/0 Current ', 'ge-0/0/0 (FUP) Current ', 'Cisco IOS Software, ',
                       '    key ', 'error: ', '192.0.2.0/24 *[Direct/0] '):
            for pump in (' ', '1', 'a '):
                yield prefix + (pump * size)[:size - len(prefix) - 1] + '!'


def test_all_parser_regexes_on_pathological_inputs():
    samples = list(pathological_inputs())
    count = 0
    for filename, line, pattern in parser_patterns():
        count += 1
        with deadline(f'{filename}:{line} {pattern.pattern!r}'):
            for sample in samples:
                pattern.fullmatch(sample)
        # Exercise the actual search operation for anchored patterns too; using
        # unanchored search on a fullmatch-only grammar would invent a new path.
        if pattern.pattern.startswith(('^', '(?m', '(?i')):
            with deadline(f'search {filename}:{line} {pattern.pattern!r}'):
                for sample in samples:
                    pattern.search(sample)
    assert count >= 294, count
    print(f'parser_regexes={count} inputs_per_regex={len(samples)}')


def test_repeated_pager_prefixes_before_later_data_are_bounded():
    import subprocess
    import sys
    from netops_helper import normalization
    # An outer process timeout also works if a regex holds the interpreter.
    program = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location('pager_probe', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
for boundary in ('\\n', '\\r'):
    text = 'Press <SPACE> to continue ' * 20000 + boundary + 'later data'
    assert module.output_status(text) == 'ok'
assert module.output_status('last line Press <SPACE> to continue or <Q> to quit:') == 'truncated'
"""
    subprocess.run([sys.executable, '-B', '-c', program, normalization.__file__],
                   check=True, timeout=60, capture_output=True)  # hard stop only


def test_refusal_classification_of_400kb_blank_lines_is_linear():
    from netops_helper import normalization
    text = (' ' * 200 + '\n') * 2000
    assert len(text) >= 400_000
    for suffix, expected in (('', 'empty'), ('% Permission denied', 'permission_denied'),
                             ('% Invalid command', 'unsupported'), ('BGP is not running', 'not_applicable')):
        # The verdict is the classification within the hard stop; a quadratic scan of 400 kB runs
        # for minutes on any machine, the linear one for milliseconds. Nothing is timed.
        with deadline('400 kB whitespace refusal classification', seconds=30):
            assert normalization.output_status(text + suffix) == expected


def test_line_prefix_regexes_preserve_fixture_and_whitespace_results():
    from netops_core.plugins.ar.read import hport
    from netops_core.plugins.cs.read import hfam
    from netops_core.plugins.ft.read import triage_health
    from netops_helper import normalization
    from support.classification_fixtures import real_captures
    root = Path(__file__).parent / 'fixtures'
    # Freeze the whitespace spelling independently of production constants.
    # Keep measured notices in both expressions so the comparison isolates whitespace behavior.
    patterns = [
        (normalization._PERMISSION, re.compile(
            r'(?mi)^\s*(?:%\s*(?:Authorization failed|Authorization denied|Permission denied|Access denied)'
            r'|This user does not have permissions for this command|error:\s*permission denied'
            r'|Line has invalid autocommand|Error:\s*(?:Permission denied|You do not have))')),
        (hfam.normalization___IOS_INVALID_INPUT, re.compile(r'(?mi)^\s*%\s*Invalid input')),
        (hport._EOS_UNAVAILABLE, re.compile(
            r'(?mi)^\s*%\s*Unavailable command(?: \(not supported on this hardware platform\))?'
            r'(?: at line [0-9]+)?\s*?$')),
        (normalization._UNSUPPORTED, re.compile(
            r'(?mi)^\s*(?:Method is not implemented on this platform\.'
            r'|%{1,2}\s*(?:Unrecognized command|Incomplete command|Ambiguous command|Invalid command|Invalid input)'
            r'|error:\s*(?:unknown command|syntax error|the [a-z0-9-]+ subsystem is not running)'
            r'|Syntax error while parsing)')),
        (normalization._NOT_CONFIGURED, re.compile(
            r'(?mi)^\s*(?:%\s*BGP (?:not active|inactive)\b|!\s*IPv6 routing not enabled\b|BGP is not running\b'
            r'|%\s*OSPF3 process does not exist in vrf [A-Za-z0-9_.:-]+ at line [0-9]+[ \t]*$'
            r'|%\s*(?:No VRF named [A-Za-z0-9_.:-]+|IP routing table vrf [A-Za-z0-9_.:-]+ does not exist)\.?[ \t]*$'
            r'|Spanning-tree is not enabled at global level\b'
            r'|%\s*Switch is not in mst mode\b'
            r'|warning: [a-z0-9-]+ subsystem not running - not needed by configuration\b)')),
    ]
    health = Path(triage_health.__file__)
    literals = [node.value for node in ast.walk(ast.parse(health.read_text()))
                if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    current = next(value for value in literals if value.startswith(r'(?m)^[^\S\n]*'))
    patterns.append((re.compile(current), re.compile(
        r'(?m)^\s*ipv[46] server\(([^)\s]*)\)\s+([0-9A-Fa-f:.]+)\s+--\s+([a-z]+)')))
    captures = {name: item[1] for name, item in real_captures(root).items()}
    # Include every fixture file, not only discovered device-capture formats.
    repository = root.parents[3]
    for directory in (root, repository / 'tests/v1/fixtures'):
        for path in directory.rglob('*'):
            if path.is_file():
                captures[str(path.relative_to(repository))] = path.read_text(errors='replace')
    for whitespace in ('', ' ', '\n', '\r\n', '\t\f\v\r\n \u001c\u00a0'):
        for message in ('% Permission denied', '% Invalid input', 'BGP is not running',
                        'error: unknown command: x', 'ipv4 server(ntp) 192.0.2.1 -- up', 'data'):
            captures[repr((whitespace, message))] = whitespace + message
    for name, text in captures.items():
        for current, previous in patterns:
            assert bool(current.search(text)) == bool(previous.search(text)), (name, current.pattern)
            if current.groups:
                assert current.findall(text) == previous.findall(text), name
    print(f'line_prefix_differential captures={len(captures)} patterns={len(patterns)} differences=0')
