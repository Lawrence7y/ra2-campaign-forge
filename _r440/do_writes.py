#!/usr/bin/env python3
"""R440 four-piece + C16 floor 728 re-pin with wx backup + sha/CR assertions + readback."""
import hashlib, os, re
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
}
SECTIONS = {
    'R14':   ROOT/'_r440/section_2.728.md',
    'LED':   ROOT/'_r440/section_ledger.md',
    'LOCK':  ROOT/'_r440/section_lock.md',
    'BOARD': ROOT/'_r440/section_board.md',
}
FLOOR_728 = 1580   # section 2.728 body measured 1582 B; floor with 2 B tolerance

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

def backup(key, path, data):
    bp = BASEDIR / f'{STAMP}_R440_{key}_{sha(data)[:12]}.bak'
    with open(bp, 'xb') as f:
        f.write(data)
    assert bp.read_bytes() == data
    print('BACKUP', key, bp.name)

orig = {}
for key, (path, exp_cr) in TARGETS.items():
    data = path.read_bytes()
    assert cr(data) == exp_cr, (key, cr(data), exp_cr)
    orig[key] = data
    backup(key, path, data)

new = {}
for key in ('R14', 'LED', 'LOCK', 'BOARD'):
    sec = SECTIONS[key].read_bytes()
    assert b'\r' not in sec and b'`' not in sec, key
    data = orig[key]
    assert data.endswith(b'\n'), key
    new[key] = data + sec
    print('PREP', key, 'orig', len(data), 'sec', len(sec), 'new', len(new[key]))
assert new['BOARD'].count(b'\n') <= 300, new['BOARD'].count(b'\n')

# C16 floor 728 + sha pin
cp = B/'check_disc.py'
cdata = cp.read_bytes()
backup('CHECKDISC', cp, cdata)
ctext = cdata.decode('utf8')
old_line = '    727: 1560,\n}'
new_line = '    727: 1560,\n    728: 1580,\n}'
assert old_line in ctext and '    728:' not in ctext, 'floor 727 anchor missing/duplicate'
ctext = ctext.replace(old_line, new_line, 1)
m = re.search(r'C16_FLOORS = \{(.*?)\n\}', ctext, re.S)
assert m, 'C16_FLOORS dict not found'
floors = {int(a): int(b) for a, b in re.findall(r'(\d+):\s*(\d+),', m.group(1))}
assert floors.get(728) == FLOOR_728 and len(floors) == 715
norm = '\n'.join('%d:%d' % (k, floors[k]) for k in sorted(floors))
new_sha = sha(norm.encode('utf8'))
pat = re.compile(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'")
assert len(pat.findall(ctext)) == 1, 'sha pin anchor not unique'
ctext = pat.sub("C16_FLOORS_SHA256 = '" + new_sha + "'", ctext, count=1)
new['CHECKDISC'] = ctext.encode('utf8')
print('C16 floors', len(floors), 'sha', new_sha)

sec728 = SECTIONS['R14'].read_text(encoding='utf8')
assert len(sec728.encode('utf8')) >= FLOOR_728
assert sec728.startswith('## 2.728')

for key, (path, exp_cr) in list(TARGETS.items()) + [('CHECKDISC', (cp, -1))]:
    data = new[key]
    if exp_cr >= 0:
        assert cr(data) == exp_cr, (key, cr(data), exp_cr)
    else:
        assert cr(data) == cr(orig[key]), (key, 'CR changed unexpectedly')
    tmp = path.with_suffix(path.suffix + '.r440tmp')
    with tmp.open('wb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)
    rb = path.read_bytes()
    assert rb == data and sha(rb) == sha(data), f'readback mismatch {key}'
    print('WRITE OK', key, 'bytes', len(rb), 'cr', cr(rb))
print('ALL WRITES DONE')
