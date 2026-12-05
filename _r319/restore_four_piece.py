#!/usr/bin/env python3
import hashlib
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
STAMP_FIRST = '20261204T202827Z'
STAMP_SECOND = '20261204T202840Z'
paths = [
    ROOT / 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md',
    ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md',
    ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md',
    ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
    ROOT / 'lead/LEAD_LOCK',
]
expected_after_first = {
    paths[0].name: '50ee61ce57010e69',
    paths[1].name: '975227a91d21d4a2',
}
for p in paths:
    bak = BASE / (p.name + '.' + STAMP_FIRST + '.bak')
    data = bak.read_bytes()
    p.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    print('RESTORED', p.name, sha[:16], 'CR', data.count(b'\r'), 'lines', len(data.splitlines(keepends=True)))
