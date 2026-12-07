#!/usr/bin/env python3
"""R496 board pre-append archival: move oldest two sections (R441/R442) to BOARD_ARCHIVE with wx backups + CR/sha asserts."""
import hashlib, os
from pathlib import Path
BASE = Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BAK = Path('/home/t628/projects/ra2-campaign-forge/lead/R17_LEAD_BASELINE')
STAMP = '20261207_R496_ARCHIVE'

def sha(b): return hashlib.sha256(b).hexdigest()
def load(p): return p.read_bytes()
def backup(tag, blob):
    p = BAK/f'{STAMP}_{tag}.bak'
    with p.open('xb') as f: f.write(blob)
    assert load(p)==blob
    print('BACKUP', p.name, len(blob), sha(blob)[:16])
def write_checked(path, old, new, tag, cr):
    cur=load(path)
    assert sha(cur)==sha(old), 'concurrent modification'
    assert old.count(b'\r')==cr and new.count(b'\r')==cr, (tag, old.count(b'\r'), new.count(b'\r'))
    backup(tag, old)
    tmp=path.with_suffix(path.suffix+'.r496tmp')
    with tmp.open('wb') as f: f.write(new)
    os.replace(tmp,path)
    got=load(path); assert got==new
    print('WROTE', path.name, len(old),'->',len(new),'lines',got.count(b'\n'),'CR',got.count(b'\r'))

bp=BASE/'STATUS_BOARD.md'; ap=BASE/'BOARD_ARCHIVE.md'
board=load(bp); arch=load(ap)
assert board.count(b'\r')==0 and board.count(b'\n')==261
assert arch.count(b'\r')==2952
lines=board.splitlines(keepends=True)
start=next(i for i,l in enumerate(lines) if l.startswith(b'## R441'))
end=next(i for i,l in enumerate(lines) if l.startswith(b'## R443'))
seg=b''.join(lines[start:end])
assert seg.count(b'\n')==9 and b'## R441' in seg and b'## R442' in seg
newboard=b''.join(lines[:start])+b''.join(lines[end:])
assert newboard.count(b'\n')==252 and newboard.count(b'\r')==0
newarch=arch+seg
assert newarch.count(b'\r')==2952
write_checked(ap,arch,newarch,'BOARD_ARCHIVE',2952)
write_checked(bp,board,newboard,'STATUS_BOARD_PRUNE',0)
print('ARCHIVE_OK', 'board_lines', newboard.count(b'\n'), 'archive_cr', newarch.count(b'\r'))
