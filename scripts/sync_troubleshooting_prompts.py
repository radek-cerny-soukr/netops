#!/usr/bin/env python3
"""Copy the canonical runbook into the installed gateway package."""
from pathlib import Path
import posixpath
import re
import sys

# The packaged copy is shown outside docs/ (wheel, `netops help`, GitHub), so relative links are
# rewritten to absolute links into the documentation tree. Keep in sync with netops.prompts.DOCS_URL.
DOCS_URL = 'https://github.com/radek-cerny-soukr/netops/blob/main/'
LINK = re.compile(r'(\[[^\]]+\]\()([^)\s#]+)((?:#[^)\s]*)?\))')


def absolute_links(text):
    def rewrite(match):
        target = match.group(2)
        if re.match(r'[A-Za-z][A-Za-z0-9+.-]*:', target):
            return match.group(0)
        path = posixpath.normpath(posixpath.join('docs', target))
        return match.group(1) + DOCS_URL + path + match.group(3)
    return LINK.sub(rewrite, text)


def main():
    root = Path(__file__).resolve().parents[1]
    source = root / 'docs/troubleshooting-by-symptom.md'
    destination = root / 'src/netops/troubleshooting-by-symptom.md'
    data = absolute_links(source.read_text(encoding='utf-8')).encode('utf-8')
    if sys.argv[1:] == ['--check']:
        if destination.exists() and destination.read_bytes() == data:
            return 0
        print('src/netops/troubleshooting-by-symptom.md differs from docs/troubleshooting-by-symptom.md with absolute links: '
              'run python3 -B scripts/sync_troubleshooting_prompts.py and commit the result', file=sys.stderr)
        return 1
    destination.write_bytes(data)
    return 0


if __name__ == '__main__':
    sys.exit(main())
