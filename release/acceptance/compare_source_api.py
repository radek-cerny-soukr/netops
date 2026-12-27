#!/usr/bin/env python3
"""Compare trusted sources or two complete verify_state MCP captures offline.

Source mode executes the catalogue producers, pagination, hash and SwitchTable
declaration of each tree. It checks just the catalogue response and table enum.
Explicit versions must match the two sources. Before the version bump, equal
versions without a declaration require parity. Use --captures with both versions
to check all served tool definitions, input schemas and upgrade responses.
"""
import argparse
import ast
from contextlib import contextmanager
import hashlib
import importlib.abc
from importlib.resources.abc import TraversableResources
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Literal, get_args
import zipfile


ROOT = Path(__file__).resolve().parents[2]
PREDECESSOR = 'f3b07ddf11679ed436704befcf727c419102a0b5'
SOURCE_DIRS = ('src', 'components/netops-helper/src', 'components/netops-core/src')
SERVER = 'components/netops-helper/src/netops_helper/server.py'
# The same text as NOT_ENROLLED_REFUSAL of verify_state.py (the compared source tree supplies its own copy of that file).
NOT_ENROLLED_REFUSAL = 'The target alias is not present in the credential vault.'


class PackageResources(TraversableResources):
    def __init__(self, directory):
        self.directory = directory

    def files(self):
        return self.directory


class SourceVersionMismatch(ValueError):
    """A requested version conflicts with the corresponding source tree."""


class SourceTree(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, root, ref):
        self.root = self.source = root
        if ref:
            archive = subprocess.check_output(['git', '-C', str(root), 'archive', '--format=zip', ref, *SOURCE_DIRS])
            self.source = zipfile.Path(io.BytesIO(archive))

    def read(self, path):
        file = self.source / path
        return file.read_text(encoding='utf-8') if file.is_file() else None

    def version(self):
        text = self.read('src/netops/__init__.py') or ''
        match = re.search(r'''(?m)^__version__\s*=\s*["'](\d+\.\d+\.\d+)["']''', text)
        if not match:
            raise ValueError('missing NetOps release version')
        return match[1]

    def get_resource_reader(self, fullname):
        # The plugin loads its profiles and audit catalogues through importlib.resources.
        package = sys.modules[fullname]
        return PackageResources((self.source / package.__spec__.loader_state).parent)

    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] not in ('netops', 'netops_helper', 'netops_core'):
            return None
        namespace = False
        for source in SOURCE_DIRS:
            base = source + '/' + fullname.replace('.', '/')
            for suffix, package in (('/__init__.py', True), ('.py', False)):
                name = base + suffix
                if (self.source / name).is_file():
                    spec = importlib.util.spec_from_loader(fullname, self, is_package=package)
                    spec.loader_state = name
                    return spec
            # Namespace packages have no source of their own. Keep their children
            # on this finder so an archive never picks them up from the checkout.
            namespace |= (self.source / base).is_dir()
        if namespace:
            return importlib.util.spec_from_loader(fullname, loader=None, is_package=True)
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        path = module.__spec__.loader_state
        module.__file__ = str(self.root / path)
        exec(compile(self.read(path), module.__file__, 'exec'), module.__dict__)


@contextmanager
def isolated(tree):
    prefixes = ('netops', 'netops_helper', 'netops_core')
    belongs = lambda name: name.split('.')[0] in prefixes
    saved = {name: module for name, module in sys.modules.items() if belongs(name)}
    for name in saved:
        del sys.modules[name]
    sys.meta_path.insert(0, tree)
    try:
        yield
    finally:
        sys.meta_path.remove(tree)
        for name in list(sys.modules):
            if belongs(name):
                del sys.modules[name]
        sys.modules.update(saved)


def public_contract(tree):
    with isolated(tree):
        from netops_helper import read_policy
        from netops_helper import tables

        # Execute these exact server declarations without loading transport/MCP.
        parsed = ast.parse(tree.read(SERVER))
        declarations = [node for node in parsed.body
                        if isinstance(node, ast.FunctionDef) and node.name == '_query_catalog_payload'
                        or isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
                                                               and target.id == 'SwitchTable'
                                                               for target in node.targets)]
        if len(declarations) != 2:
            raise ValueError('expected the real server catalogue function and SwitchTable declaration')
        namespace = dict(Any=Any, Literal=Literal, SWITCH_TABLE_FIELDS=tables.FIELDS,
                         SWITCH_TABLE_BINDINGS=getattr(tables, 'BINDINGS', None),  # absent in the oldest comparable trees
                         public_query_catalog=read_policy.public_query_catalog,
                         public_query_metadata=read_policy.public_query_metadata,
                         normalize_platform=read_policy.normalize_platform, re=re, json=json, hashlib=hashlib,
                         CATALOG_PLATFORM_FILTER=getattr(read_policy, 'CATALOG_PLATFORM_FILTER', None))
        exec(compile(ast.Module(body=declarations, type_ignores=[]), SERVER, 'exec'), namespace)
        enum = list(get_args(namespace['SwitchTable']))
        if not enum or not all(isinstance(name, str) and name for name in enum):
            raise ValueError('invalid SwitchTable enumeration')
        pages, offset = [], 0
        while True:
            page = namespace['_query_catalog_payload'](offset=offset, limit=100)
            pages.append({'reply': {'result': {'structuredContent': page, 'isError': False}}})
            following = page.get('next_offset')
            if type(following) is not int or following <= offset:
                break
            offset = following
        default = {'reply': {'result': {'structuredContent': namespace['_query_catalog_payload'](), 'isError': False}}}
        return enum, pages, default


def capture(tree, tool_names):
    enum, pages, default = public_contract(tree)
    # Source mode holds unrelated definitions constant. Never substitute these for captured tools/list pages.
    tools = [{'name': name, 'inputSchema': {'type': 'object'}} for name in tool_names if name != 'switch_read']
    tools.append({'name': 'switch_read', 'inputSchema': {'type': 'object', 'properties': {
        'table': {'type': 'string', 'enum': enum}}}})
    # The offline server has no prompts: it carries the explicit "method not found" answer, as a captured server does.
    calls = {'tools/list': {'reply': {'result': {'tools': tools}}},
             'prompts/list': {'reply': {'error': {'code': -32601, 'message': 'Method not found'}}},
             'read_query_catalog': default, 'read_query_catalog_pages': pages}
    for name in ('helper_status', 'target_scope', 'audit_status', 'admin_status'):
        calls[name] = {'reply': {'result': {'structuredContent': {'offline_constant': name}, 'isError': False}}}
    # The refusal both captures of a real upgrade carry (verify_state.NOT_ENROLLED_REFUSAL), held constant like the rest.
    calls['ssh_read_not_enrolled'] = {'reply': {'result': {'structuredContent': {'error': NOT_ENROLLED_REFUSAL}, 'isError': True}}}
    return {'calls': calls}


def source_changes(items):
    """Project a validated release declaration onto the two objects measured in source mode."""
    for item in items:
        if (item['tool'], item['kind']) == ('read_query_catalog', 'response'):
            yield item
        elif (item['tool'], item['kind']) == ('switch_read', 'definition'):
            pointer = '/inputSchema/properties/table/enum'
            fields = {key: {pointer: item[key][pointer]} if pointer in item.get(key, {}) else {}
                      for key in ('changed_keys', 'added_keys')}
            fields['removed_keys'] = [p for p in item.get('removed_keys', []) if p == pointer]
            if any(fields.values()):
                yield dict(item, **fields)


def schema_problems(verify, capture, side):
    # compare_mcp checks the page chain, names and exact differences. A missing
    # schema must also fail when it is missing from BOTH captures.
    tools, _ = verify.listed(capture.get('calls', {}), 'tools/list', 'tools', True)
    return [f"{side} {tool.get('name')}: missing or invalid inputSchema" for tool in tools
            if isinstance(tool, dict) and (not isinstance(tool.get('inputSchema'), dict)
                                          or tool['inputSchema'].get('type') != 'object')]


def load_verify(root):
    spec = importlib.util.spec_from_file_location('source_api_verify', root / 'release/acceptance/verify_state.py')
    verify = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verify)
    return verify


def compare(root, from_ref=PREDECESSOR, to_ref=None, *, from_version=None, to_version=None,
            declaration=None, captures=None):
    verify = load_verify(root)
    if captures:
        before, after = (json.loads(path.read_bytes()) for path in captures)
        scope = 'MCP captures: all tool definitions and input schemas, prompts, capabilities and upgrade responses'
        from_ref, to_ref = (path.name for path in captures)
    else:
        old, new = SourceTree(root, from_ref), SourceTree(root, to_ref)
        versions = old.version(), new.version()
        for flag, requested, actual in (('--from-version', from_version, versions[0]),
                                        ('--to-version', to_version, versions[1])):
            if requested is not None and requested != actual:
                raise SourceVersionMismatch(f'{flag} {requested} does not match source version {actual}')
        from_version, to_version = versions
        names = verify.required_tools()
        before, after = capture(old, names), capture(new, names)
        scope = 'source catalogue pages/hash and switch_read table enum; unrelated API held constant'

    path = declaration or root / verify._api_changes().declaration_path(from_version, to_version)
    items, problems, info = verify.load_api_changes(path, {'FROM_VERSION': from_version, 'TO_VERSION': to_version})
    if info is None and (declaration or from_version != to_version):
        problems.append('missing API change declaration')
    if not captures:
        items = list(source_changes(items))
    tools_ok, tools_detail, responses_ok, responses_detail = verify.compare_mcp(
        before, after, from_version, to_version, items, problems)
    if captures:
        issues = schema_problems(verify, before, 'FROM') + schema_problems(verify, after, 'TO')
        if issues:
            tools_ok = False
            tools_detail += '; capture: ' + '; '.join(issues)
    return {'from_ref': from_ref, 'to_ref': to_ref or 'working-tree',
            'from_version': from_version, 'to_version': to_version, 'scope': scope,
            'declaration': info['file'] if info else None,
            'definitions': {'result': 'PASS' if tools_ok else 'FAIL', 'detail': tools_detail},
            'responses': {'result': 'PASS' if responses_ok else 'FAIL', 'detail': responses_detail}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--from-ref', help='default: released 1.0.28')
    parser.add_argument('--to-ref', help='default: current working tree')
    parser.add_argument('--from-version')
    parser.add_argument('--to-version')
    parser.add_argument('--declaration', type=Path, help='default: release/acceptance/api-changes-<from>-<to>.json')
    parser.add_argument('--captures', type=Path, nargs=2, metavar=('BEFORE', 'AFTER'))
    args = parser.parse_args(argv)
    if args.captures and (args.from_ref or args.to_ref or not args.from_version or not args.to_version):
        parser.error('--captures requires both versions and no source refs')
    try:
        result = compare(args.root.resolve(), args.from_ref or PREDECESSOR, args.to_ref, from_version=args.from_version,
                         to_version=args.to_version, declaration=args.declaration, captures=args.captures)
    except SourceVersionMismatch as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))
    return int(any(result[k]['result'] != 'PASS' for k in ('definitions', 'responses')))


if __name__ == '__main__':
    raise SystemExit(main())
