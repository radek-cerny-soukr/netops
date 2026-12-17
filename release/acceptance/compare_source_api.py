#!/usr/bin/env python3
"""Offline catalogue/SwitchTable comparison through the real upgrade verifier.

Read both source trees in memory. Execute their real public catalogue producers,
server pagination/hash function and SwitchTable type declaration. Other tool
definitions and compared responses are held constant: this is a scoped source
regression check, not a live MCP upgrade or a replacement for upgrade-check.sh.
Requires the predecessor commit in the local Git object database; no network,
engine transport, credentials or runtime dependencies are used.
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
PREDECESSOR = 'd803ddeaa34dd0470572c7327ddbbc6294649c2f'
SOURCE_DIRS = ('src', 'components/netops-helper/src', 'components/netops-core/src')
SERVER = 'components/netops-helper/src/netops_helper/server.py'
# The same text as NOT_ENROLLED_REFUSAL of verify_state.py (the compared source tree supplies its own copy of that file).
NOT_ENROLLED_REFUSAL = 'The target alias is not present in the credential vault.'


class PackageResources(TraversableResources):
    def __init__(self, directory):
        self.directory = directory

    def files(self):
        return self.directory


class SourceTree(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, root, ref):
        self.root = self.source = root
        if ref:
            archive = subprocess.check_output(['git', '-C', str(root), 'archive', '--format=zip', ref, *SOURCE_DIRS])
            self.source = zipfile.Path(io.BytesIO(archive))

    def read(self, path):
        file = self.source / path
        return file.read_text(encoding='utf-8') if file.is_file() else None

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
        pages, offset = [], 0
        while True:
            page = namespace['_query_catalog_payload'](offset=offset, limit=100)
            pages.append({'reply': {'result': {'structuredContent': page, 'isError': False}}})
            offset = page['next_offset']
            if offset is None:
                break
        # The call without arguments: the first page of the server default (limit 25), as the capture of verify_state holds it.
        default = {'reply': {'result': {'structuredContent': namespace['_query_catalog_payload'](offset=0, limit=25), 'isError': False}}}
        return enum, pages, default


def capture(tree, tool_names):
    enum, pages, default = public_contract(tree)
    # Only this genuine schema field differs in the reviewed definition change; the other tools of the roles (the
    # verifier requires them all in tools/list) are held constant.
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


def compare(root, from_ref, to_ref=None):
    spec = importlib.util.spec_from_file_location('source_api_verify', root / 'release/acceptance/verify_state.py')
    verify = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verify)
    items, problems, _ = verify.load_api_changes(root / 'release/acceptance/api-changes-1.0.7-1.0.8.json',
                                                {'FROM_VERSION': '1.0.7', 'TO_VERSION': '1.0.8'})
    names = verify.required_tools()
    before, after = capture(SourceTree(root, from_ref), names), capture(SourceTree(root, to_ref), names)
    tools_ok, tools_detail, responses_ok, responses_detail = verify.compare_mcp(
        before, after, '1.0.7', '1.0.8', items, problems)
    return {'from_ref': from_ref, 'to_ref': to_ref or 'working-tree',
            'scope': 'source catalogue pages/hash and switch_read table enum; unrelated API held constant',
            'definitions': {'result': 'PASS' if tools_ok else 'FAIL', 'detail': tools_detail},
            'responses': {'result': 'PASS' if responses_ok else 'FAIL', 'detail': responses_detail}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--from-ref', default=PREDECESSOR)
    parser.add_argument('--to-ref', help='default: current working tree')
    args = parser.parse_args()
    result = compare(args.root.resolve(), args.from_ref, args.to_ref)
    print(json.dumps(result, indent=2))
    return int(any(result[k]['result'] != 'PASS' for k in ('definitions', 'responses')))


if __name__ == '__main__':
    raise SystemExit(main())
