#!/usr/bin/env python3
"""R485 board archiver: move earliest 2 sections to archive under wx backup + CR/sha assertions."""
from pathlib import Path
import hashlib, time
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TIER=ROOT/'lead/next_re_20261117_r14'
BASE=ROOT/'R17_LEAD_BASELINE'
board=TIER/'STATUS_BOARD.md'; archive=TIER/'BOARD_ARCHIVE.md'
stamp=time.strftime('%Y%m%d%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(p,tag):
    old=p.read_bytes()
    b=BASE/f'r485_{stamp}_{tag}.wx.bak'
    with b.open('xb') as f: f.write(old)
    assert b.read_bytes()==old
    return old,sha(old),b
# Read canonical state
old_board,board_sha,bak_board=backup(board,'STATUS_BOARD_pre_archive')
old_arch,arch_sha,bak_arch=backup(archive,'BOARD_ARCHIVE_pre_archive')
assert old_board.count(b'\r')==0 and old_arch.count(b'\r')==2952
text=old_board.decode('utf-8')
lines=text.splitlines(keepends=True)
assert len(lines)==259,(len(lines),)
# sections are 1-based line ranges: R430 lines 1-4, R431 lines 5-9, then blank line 10
assert lines[0].startswith('## R430') and lines[4].startswith('## R431')
assert lines[9]=='\n' and lines[10].startswith('## R431')
moved=''.join(lines[:10])
remain=''.join(lines[10:])
# Archive: prepend migrated content before existing first line (archive is CR-heavy but tail LF; preserve bytes exactly)
new_arch=old_arch+moved.encode('utf-8')
assert new_arch.count(b'\r')==2952, new_arch.count(b'\r')
# Board: remaining content; ensure no CR
assert '\r' not in remain
new_board=remain.encode('utf-8')
assert new_board.count(b'\r')==0
assert new_board.count(b'\n')==249,(new_board.count(b'\n'),)
# Single-shot writes
board.write_bytes(new_board); archive.write_bytes(new_arch)
# Readback
assert board.read_bytes()==new_board and board.read_bytes().count(b'\r')==0
assert archive.read_bytes()==new_arch and archive.read_bytes().count(b'\r')==2952
print('board',board_sha[:12],'->',sha(new_board)[:12],'lines',len(lines),'->',new_board.count(b'\n'))
print('archive',arch_sha[:12],'->',sha(new_arch)[:12],'CR 2952 preserved, moved lines',moved.count('\n'))
print('backups',bak_board.name,bak_arch.name)
