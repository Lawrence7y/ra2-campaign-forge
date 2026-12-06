#!/usr/bin/env python3
# R386 board pre-append archive: move first two section groups R341,R342 to BOARD_ARCHIVE.
import hashlib, os, re, time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
B=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
A=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')
def backup(tag,p,raw):
    name=time.strftime('%Y%m%dT%H%M%S')+'_R386_'+tag+'_'+sha(raw)[:12]+'.bak'
    path=os.path.join(BASE,name)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(raw)
    assert open(path,'rb').read()==raw
    return name
raw_b=open(B,'rb').read(); raw_a=open(A,'rb').read()
assert cr(raw_b)==0 and cr(raw_a)==2952 and raw_b.count(b'\n')==263, (cr(raw_b),cr(raw_a),raw_b.count(b'\n'))
starts=[m.start() for m in re.finditer(rb'(?m)^## R\d+',raw_b)]
assert len(starts)>=3, len(starts)
cut=starts[2]
moved=raw_b[:cut]; kept=raw_b[cut:]
assert moved.startswith(b'## R') and moved.count(b'\n## R')==1 and kept.startswith(b'## R343'), (moved[:16],moved.count(b'\n## R'),kept[:16])
bb=backup('BOARD_PREARCHIVE',B,raw_b); ab=backup('ARCHIVE_PREARCHIVE',A,raw_a)
new_a=raw_a.rstrip(b'\n')+b'\n\n'+moved.rstrip(b'\n')+b'\n'
assert sha(raw_a)[:12] in ab and sha(raw_b)[:12] in bb
with open(A,'wb') as f: f.write(new_a)
with open(B,'wb') as f: f.write(kept)
assert open(A,'rb').read()==new_a and open(B,'rb').read()==kept
assert cr(new_a)==2952 and cr(kept)==0 and kept.count(b'\n')<=260
print('ARCHIVE_OK old_board=263 new_board=%d moved_sections=2 archive_cr=2952 backups=%s,%s'%(kept.count(b'\n'),bb,ab))
