# -*- coding: utf-8 -*-
"""R279 board discipline: board is exactly 260 lines (>= 260) so archive the two oldest
records into BOARD_ARCHIVE.md (CR must stay 2952, board CR 0), then report the new line count."""
import hashlib,os,re,time
B='/home/t628/projects/ra2-campaign-forge/'
BRD=B+'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARC=B+'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BASE=B+'R17_LEAD_BASELINE/'
TS=time.strftime('%Y%m%dT%H%M%S')
b=open(BRD,'rb').read(); a=open(ARC,'rb').read()
assert b.count(b'\r')==0, 'board CR drift'
assert a.count(b'\r')==2952, ('archive CR', a.count(b'\r'))
n0=b.count(b'\n'); assert n0>=260, n0
idx=[m.start() for m in re.finditer(rb'(?m)^## R\d+', b)]
print('board lines',n0,'records',len(idx))
assert len(idx)>=4, 'need >=4 records'
cut=idx[-2]
tail=b[cut:]; head=b[:cut]
assert tail.startswith(b'## R') and head.count(b'\n')>=10
for p,name in ((BRD,'STATUS_BOARD.md'),(ARC,'BOARD_ARCHIVE.md')):
    dst=BASE+name+'.r279.'+TS+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    print('BACKUP',dst,os.path.getsize(dst),hashlib.sha256(open(dst,'rb').read()).hexdigest()[:16])
open(ARC,'ab').write(b'\n'+tail.replace(b'\r',b''))
open(BRD,'wb').write(head)
b2=open(BRD,'rb').read(); a2=open(ARC,'rb').read()
print('after: board lines',b2.count(b'\n'),'CR',b2.count(b'\r'),'| archive CR',a2.count(b'\r'),'bytes',len(a2))
assert b2.count(b'\r')==0 and b2.count(b'\n')<210
assert a2.count(b'\r')==2952
open(B+'_r279_lead/w1_archive.txt','w').write(
 'before %d lines\narchived %d lines\nboard now %d lines CR %d\narchive CR %d bytes %d\n'
 %(n0, tail.count(b'\n'), b2.count(b'\n'), b2.count(b'\r'), a2.count(b'\r'), len(a2)))
print('OK')
