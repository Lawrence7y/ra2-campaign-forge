#!/usr/bin/env python3
"""R297T four-piece append with wx exclusive backups, sha/CR assertions and readback."""
from pathlib import Path
import hashlib
import sys

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
D = ROOT / 'lead/next_re_20261117_r14'
FILES = {
    'r14': (D / 'R14_COMMON.md', 1081, 'r14_r297T_section.txt'),
    'ledger': (ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md', 337, 'ledger_r297T_section.txt'),
    'lock': (ROOT / 'lead/LEAD_LOCK', 137, 'lock_r297T_section.txt'),
    'board': (D / 'STATUS_BOARD.md', 0, 'board_r297T_section.txt'),
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def append_one(key, path, expected_cr, section_file):
    old = path.read_bytes()
    cr = old.count(b'\r')
    if cr != expected_cr:
        raise SystemExit('%s CR mismatch %d != %d' % (key, cr, expected_cr))
    section = (Path('/home/t628/projects/ra2-campaign-forge/_r297/lead') / section_file).read_bytes()
    if b'\r' in section:
        raise SystemExit('%s section contains CR' % key)
    backup = BASE / ('%s.bak_r297T_%s' % (key, sha(old)[:12]))
    with backup.open('xb') as fh:
        fh.write(old)
    new = old + section
    path.write_bytes(new)
    back = path.read_bytes()
    ok = back == new and back.count(b'\r') == expected_cr
    print('%s old_sha=%s new_sha=%s cr=%d backup=%s ok=%s' %
          (key, sha(old), sha(back), back.count(b'\r'), backup.name, ok))
    if not ok:
        raise SystemExit('%s readback failed' % key)
    return old, back

if __name__ == '__main__':
    for key, (path, cr, sec) in FILES.items():
        append_one(key, path, cr, sec)
