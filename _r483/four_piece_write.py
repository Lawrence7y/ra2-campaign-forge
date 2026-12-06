#!/usr/bin/env python3
"""R481 four-piece writer: wx backup -> assert old sha256/CR -> single write -> readback.
Usage: four_piece_write.py result.json
result.json must contain keys: r14_add, ledger_add, lock_add, board_add.
"""
from pathlib import Path
import hashlib, json, sys, time

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TIER = ROOT / 'lead/next_re_20261117_r14'
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d%H%M%S')

JOBS = [
    ('R14', TIER/'R14_COMMON.md', 'r14_add', 1081),
    ('LEDGER', ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 'ledger_add', 337),
    ('LOCK', ROOT/'lead/LEAD_LOCK', 'lock_add', 137),
    ('BOARD', TIER/'STATUS_BOARD.md', 'board_add', 0),
]

def sha(b): return hashlib.sha256(b).hexdigest()

def append_file(path, addition, expected_cr, label):
    old = path.read_bytes(); old_sha = sha(old)
    cr = old.count(b'\r')
    assert cr == expected_cr, (label, 'CR mismatch', cr, expected_cr)
    add_b = addition.encode('utf-8')
    if expected_cr == 0:
        assert b'\r' not in add_b, (label, 'CR in LF-only addition')
    new = old + add_b
    bak = BASE / f'r483_{STAMP}_{path.name.replace(".", "_")}.bak'
    with bak.open('xb') as f: f.write(old)
    assert sha(bak.read_bytes()) == old_sha, (label, 'backup sha')
    with path.open('wb') as f: f.write(new)
    got = path.read_bytes()
    assert got == new and got.count(b'\r') == expected_cr, (label, 'readback')
    return {'path':str(path),'old_sha':old_sha,'new_sha':sha(got),'old_cr':cr,'new_cr':got.count(b'\r'),
            'new_lines':got.count(b'\n'),'backup':str(bak)}

def main():
    data = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
    done = []
    for label, path, key, cr in JOBS:
        done.append(append_file(path, data[key], cr, label))
    if done[-1]['new_lines'] >= 260:
        raise SystemExit('board reached archive threshold; must archive first')
    (ROOT/'_r483/four_piece_write.json').write_text(json.dumps(done,indent=2)+'\n')
    for d in done:
        print(d['path'].split('/')[-1], d['old_sha'][:12], '->', d['new_sha'][:12],
              'CR', d['old_cr'], '->', d['new_cr'], 'lines', d['new_lines'])

if __name__ == '__main__': main()
