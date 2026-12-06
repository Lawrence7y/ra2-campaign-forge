#!/usr/bin/env python3
"""R438 four-piece + gate write with wx backup + sha/CR assertions + readback.
Also archives earliest 2 board sections (R386/R387) before appending R438.
"""
import hashlib
import os
from datetime import datetime
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
B = ROOT / 'lead/next_re_20261117_r14'
BASEDIR = ROOT / 'R17_LEAD_BASELINE'
STAMP = datetime.now().strftime('%Y%m%dT%H%M%S')

TARGETS = {
    'R14':   (B/'R14_COMMON.md', 1081),
    'LED':   (ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LOCK':  (ROOT/'lead/LEAD_LOCK', 137),
    'BOARD': (B/'STATUS_BOARD.md', 0),
    'ARCH':  (B/'BOARD_ARCHIVE.md', 2952),
}
SECTIONS = {
    'R14':   ROOT/'_r438/section_2.726.md',
    'LED':   ROOT/'_r438/section_ledger.md',
    'LOCK':  ROOT/'_r438/section_lock.md',
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def cr(b):
    return b.count(b'\r')

def backup(key, path, data):
    bname = f'{STAMP}_R438_{key}_{sha(data)[:12]}.bak'
    bp = BASEDIR / bname
    with open(bp, 'xb') as f:
        f.write(data)
    assert bp.read_bytes() == data
    print('BACKUP', key, bp.name, 'bytes', len(data))
    return bp

# Phase 1: snapshot all originals + assert CR
orig = {}
for key, (path, exp_cr) in TARGETS.items():
    data = path.read_bytes()
    assert cr(data) == exp_cr, (key, cr(data), exp_cr)
    orig[key] = data
    backup(key, path, data)
print('PHASE1 orig CR all OK')

# Phase 2: prepare new contents
new = {}
for key in ('R14','LED','LOCK'):
    sec = SECTIONS[key].read_bytes()
    assert b'\r' not in sec, f'{key} section has CR'
    data = orig[key]
    assert data.endswith(b'\n') or data.endswith(b'\r\n')
    new[key] = data + sec if data.endswith(b'\n') else data + b'\n' + sec
    print('PREP', key, 'orig', len(data), 'sec', len(sec), 'new', len(new[key]))

# Board: archive first 2 sections (R386/R387), then append R438
board = orig['BOARD'].decode('utf8')
lines = board.split('\n')
# boundaries: index0 R386, index7 R387, index13 R388
assert lines[0].startswith('## R386') and lines[7].startswith('## R387') and lines[13].startswith('## R388')
archive_chunk = '\n'.join(lines[0:13]) + '\n'  # through line index12 (blank before R388)
remaining = '\n'.join(lines[13:])  # keep from R388 onward
new['ARCH'] = orig['ARCH'] + archive_chunk.encode('utf8')
sec_board = (ROOT/'_r438/section_board.md').read_bytes()
assert b'\r' not in sec_board
# remaining currently ends with '\n' (last empty split entry)
new['BOARD'] = remaining.encode('utf8') + sec_board
# count board lines after: LF count should be <= 300
blf = new['BOARD'].count(b'\n')
print('BOARD after archive+append LF', blf, 'bytes', len(new['BOARD']))
assert blf <= 300, blf

# Phase 3: write atomically (write temp then os.replace), verify CR + readback
for key, (path, exp_cr) in TARGETS.items():
    data = new[key]
    assert cr(data) == exp_cr, (key, cr(data), exp_cr)
    tmp = path.with_suffix(path.suffix + '.r438tmp')
    with tmp.open('wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    rb = path.read_bytes()
    assert rb == data, f'readback mismatch {key}'
    assert sha(rb) == sha(data)
    assert cr(rb) == exp_cr
    print('WRITE OK', key, 'path', path, 'bytes', len(rb), 'cr', cr(rb))
print('PHASE3 all writes + readback OK')

# Phase 4: write check_disc.py floor table + sha pin
cp = B/'check_disc.py'
cdata = cp.read_bytes()
assert cr(cdata) >= 0
ctext = cdata.decode('utf8')
backup('CHECKDISC', cp, cdata)
# add floor 726 after 725 entry
old_line = '    725: 1800,\n}'
new_line = '    725: 1800,\n    726: 2580,\n}'
assert old_line in ctext, 'floor 725 anchor not found'
ctext2 = ctext.replace(old_line, new_line, 1)
old_sha = "C16_FLOORS_SHA256 = 'e513eb1046928495ed38d32f2d633d3d676967209f90669b0bfb3d4ed4896c99'"
new_sha = "C16_FLOORS_SHA256 = '251d2ec1b789db63c81911b0766e02718d483278742c63a97af14ee6a5be34a3'"
assert old_sha in ctext2
ctext2 = ctext2.replace(old_sha, new_sha, 1)
# verify normalized sha matches
import re
m = re.search(r'C16_FLOORS = \{(.*?)\n\}', ctext2, re.S)
floors = dict((int(a),int(b)) for a,b in re.findall(r'(\d+):\s*(\d+),', m.group(1)))
norm = '\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors))
assert hashlib.sha256(norm.encode()).hexdigest() == '251d2ec1b789db63c81911b0766e02718d483278742c63a97af14ee6a5be34a3'
tmp = cp.with_suffix('.r438tmp')
tmp.write_bytes(ctext2.encode('utf8'))
os.replace(tmp, cp)
assert cp.read_bytes() == ctext2.encode('utf8')
print('CHECKDISC floor+sha write OK, floors', len(floors), 'max', max(floors))
print('ALL WRITES DONE')
