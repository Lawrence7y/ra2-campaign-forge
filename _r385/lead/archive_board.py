#!/usr/bin/env python3
# R385 board pre-append archive: move first two section groups to BOARD_ARCHIVE.
import hashlib, os, re, time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
B=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
A=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def cr(p): return open(p,'rb').read().count(b'\r')
def backup(tag,p,raw):
    name=time.strftime('%Y%m%dT%H%M%S')+'_R385_'+tag+'_'+hashlib.sha256(raw).hexdigest()[:12]+'.bak'
    path=os.path.join(BASE,name)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(raw)
    assert open(path,'rb').read()==raw
    return path
raw_b=open(B,'rb').read(); raw_a=open(A,'rb').read()
assert cr(B)==0 and cr(A)==2952 and raw_b.count(b'\n')==266
starts=[m.start() for m in re.finditer(rb'(?m)^## R',raw_b)]
assert len(starts)>=3, len(starts)
cut=starts[2]
moved=raw_b[:cut]; kept=raw_b[cut:]
assert moved.count(b'\n## R')==2 and kept.startswith(b'## R341')
bb=backup('BOARD_PREARCHIVE',B,raw_b); ab=backup('ARCHIVE_PREARCHIVE',A,raw_a)
new_a=raw_a.rstrip(b'\n')+b'\n\n'+moved.rstrip(b'\n')+b'\n'
with open(A,'wb') as f: f.write(new_a)
with open(B,'wb') as f: f.write(kept)
assert open(A,'rb').read()==new_a and open(B,'rb').read()==kept
assert cr(A)==2952 and cr(B)==0 and kept.count(b'\n')<=260
print('ARCHIVE_OK old_board_lines=266 new_board_lines=%d moved_sections=2 old_archive_cr=2952 new_archive_cr=%d backups=%s,%s'%(kept.count(b'\n'),cr(A),os.path.basename(bb),os.path.basename(ab)))
