#!/usr/bin/env python3
"""R444 board archive: move earliest 2 sections R392/R393 to BOARD_ARCHIVE, wx backups, sha/CR assert, readback."""
import hashlib, os
from datetime import datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
B=ROOT/'lead/next_re_20261117_r14'
SB=B/'STATUS_BOARD.md'; BA=B/'BOARD_ARCHIVE.md'
def sha(b):return hashlib.sha256(b).hexdigest()
def cr(b):return b.count(b'\r')
sb=SB.read_bytes(); ba=BA.read_bytes()
assert cr(sb)==0 and sb.count(b'\n')==259,('sb',cr(sb),sb.count(b'\n'))
assert cr(ba)==2952,('ba cr',cr(ba))
s=sb.decode('utf8'); lines=s.splitlines(keepends=True)
# first two sections end at the line before '## R394'
end=next(i for i,l in enumerate(lines) if l.startswith('## R394'))
move=''.join(lines[:end]); rest=''.join(lines[end:])
assert move.count('## R39')==2 and '## R392' in move and '## R393' in move
assert rest.startswith('## R394')
# append to archive (CR preserved: archive is CRLF tooling but section bytes are LF-only from board;
# prior R442/R441 archives moved LF text as-is; assert archive CR unchanged)
new_ba=ba+(('\n'+move) if not ba.endswith(b'\n') else move).encode('utf8')
assert cr(new_ba)==cr(ba),('archive CR shifted',cr(new_ba))
new_sb=rest.encode('utf8')
assert cr(new_sb)==0 and new_sb.count(b'\n')==259-move.count('\n')
for tag,path,old,new in [('BOARD',SB,sb,new_sb),('ARCHIVE',BA,ba,new_ba)]:
    bk=ROOT/'R17_LEAD_BASELINE'/f'{datetime.now().strftime("%Y%m%dT%H%M%S.%f")}_R444_ARCHIVE_{tag}_{sha(old)[:12]}.bak'
    with open(bk,'xb') as f:f.write(old);f.flush();os.fsync(f.fileno())
    assert bk.read_bytes()==old
    tmp=path.with_suffix(path.suffix+'.r444archtmp')
    with tmp.open('wb') as f:f.write(new);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
    rb=path.read_bytes();assert rb==new and sha(rb)==sha(new)
    print('ARCHIVE_WRITE_OK',tag,'oldsha',sha(old)[:16],'newsha',sha(rb)[:16],'cr',cr(rb),'lf',rb.count(b'\n'))
print('BOARD_ARCHIVE_DONE moved_lines',move.count('\n'),'remaining_lf',new_sb.count(b'\n'))
