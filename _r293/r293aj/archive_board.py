#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293AJ board archive: move earliest two sections to BOARD_ARCHIVE with wx backup."""
import hashlib
from pathlib import Path
import sys
BASE=Path('lead/next_re_20261117_r14')
BOARD=BASE/'STATUS_BOARD.md'; ARCH=BASE/'BOARD_ARCHIVE.md'; BK=BASE/'R17_LEAD_BASELINE'

def sha(b): return hashlib.sha256(b).hexdigest()
board=BOARD.read_bytes(); arch=ARCH.read_bytes()
assert board.count(b'\r')==0 and arch.count(b'\r')==2952
text=board.decode('utf-8')
lines=text.splitlines(keepends=True)
# section starts
starts=[i for i,l in enumerate(lines) if l.startswith('## ')]
assert len(starts)>=3, starts[:5]
# move first two sections: lines[starts[0]:starts[2]]
cut=starts[2]
moved=''.join(lines[:cut]); remain=''.join(lines[cut:])
assert moved.startswith('## ') and remain.startswith('## ')
# unique wx backups
for p,tag in ((BOARD,'BOARD'),(ARCH,'ARCHIVE')):
    i=0
    while True:
        bp=BK/('R293AJ_ARCH_%s_%d.bak'%(tag,i))
        try:
            with bp.open('xb') as f: f.write(p.read_bytes())
            break
        except FileExistsError: i+=1
    print('BACKUP',tag,bp.name)
new_arch=arch.decode('utf-8')+'\n'+moved.rstrip('\n')+'\n'
BOARD.write_text(remain, encoding='utf-8', newline='')
ARCH.write_text(new_arch, encoding='utf-8', newline='')
rb=BOARD.read_bytes(); ra=ARCH.read_bytes()
ok=(rb.count(b'\r')==0 and ra.count(b'\r')==2952 and sha(rb)==sha(remain.encode()) and sha(ra)==sha(new_arch.encode()))
print('PASS' if ok else 'FAIL','| board_lines',rb.count(b'\n'),'| board_cr',rb.count(b'\r'),'| archive_cr',ra.count(b'\r'))
print('MOVED_SECTIONS',moved.count('## '),'first',moved.splitlines()[0][:80])
sys.exit(0 if ok else 1)
