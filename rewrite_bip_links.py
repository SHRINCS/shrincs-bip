#!/usr/bin/env python3

import re
from pathlib import Path

"""
`make bip-shrincs` writes the specification to `bips/bip-XXXX.md`, beside an
asset directory `bips/bip-XXXX/` which holds the files it links to. This
script rewires every link to point to `bips/bip-XXXX/...` so the links
resolve from the location of the packaged specification.
Only relative link targets are rewritten.

Run from the repository root.
"""

PACKAGED_DIRS = ('img', 'impl', 'docs')
BIP_DIR = 'bip-XXXX'
SPEC_PATH = Path('bips') / f'{BIP_DIR}.md'

regex_link = re.compile(
  r'(?P<open>]\(|(?:src|href)=")'
  r'(?P<dot>\./)?'
  r'(?P<dir>%s)/' % '|'.join(PACKAGED_DIRS))


def rewire(markdown: str) -> str:
  return regex_link.sub(lambda m: f'{m["open"]}{m["dot"] or ""}{BIP_DIR}/{m["dir"]}/', markdown)


markdown = SPEC_PATH.read_text(encoding='utf-8')
SPEC_PATH.write_text(rewire(markdown), encoding='utf-8')
