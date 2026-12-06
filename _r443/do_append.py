#!/usr/bin/env python3
"""R443 four-piece append. wx unique backup, old sha/CR assertion, atomic write, readback."""
import hashlib, os, sys
from datetime import datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
B=ROOT/'lead/next_re_20261117_r14'
R=ROOT/'_r443'
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

# (target, section file, expected CR, expected LF before, append-with-leading-newline)
JOBS=[
    ('R14',   B/'R14_COMMON.md',                          1081, 22075, R/'section_2.731.md', True),
    ('LEDGER',ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',  337, 53753, R/'section_ledger.md', True),
    ('LOCK',  ROOT/'lead/LEAD_LOCK',                       137, 13626, R/'section_lock.md', True),
    ('BOARD', B/'STATUS_BOARD.md',                           0,   249, R/'section_board.md', True),
]
for tag,path,ecr,elf,sec,lead_nl in JOBS:
    old=path.read_bytes()
    assert cr(old)==ecr, (tag,'old CR',cr(old),ecr)
    assert old.count(b'\n')==elf, (tag,'old LF',old.count(b'\n'),elf)
    body=sec.read_bytes()
    assert cr(body)==0, (tag,'section CR',cr(body))
    assert body.endswith(b'\n')
    add=(b'\n' if lead_nl else b'')+body
    new=old+add
    assert cr(new)==ecr, (tag,'new CR',cr(new))
    assert new.count(b'\n')==elf+add.count(b'\n'), (tag,'new LF')
    bk=ROOT/'R17_LEAD_BASELINE'/f'{datetime.now().strftime("%Y%m%dT%H%M%S.%f")}_R443_{tag}_{sha(old)[:12]}.bak'
    with open(bk,'xb') as f: f.write(old); f.flush(); os.fsync(f.fileno())
    assert bk.read_bytes()==old, (tag,'backup mismatch')
    tmp=path.with_suffix(path.suffix+'.r443tmp')
    with tmp.open('wb') as f: f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,path)
    rb=path.read_bytes()
    assert rb==new and sha(rb)==sha(new), (tag,'readback mismatch')
    print('WRITE_OK',tag,'backup',bk.name,'oldsha',sha(old)[:16],'newsha',sha(rb)[:16],
          'cr',cr(rb),'lf',rb.count(b'\n'))
print('ALL_FOUR_PIECES_OK')
