# -*- coding: utf-8 -*-
"""R278 board discipline: board reached >=260 lines (276). Archive the two oldest segments
(the bottom two records R283 and R282) into BOARD_ARCHIVE.md, preserving its CR=2952
(append text contains no CR at all) and STATUS_BOARD CR=0."""
import hashlib,os,re,time
B='/home/t628/projects/ra2-campaign-forge/'
BRD=B+'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARC=B+'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BASE=B+'R17_LEAD_BASELINE/'
TS=time.strftime('%Y%m%dT%H%M%S')
b=open(BRD,'rb').read(); a=open(ARC,'rb').read()
assert b.count(b'\r')==0; assert a.count(b'\r')==2952
print('before board lines', b.count(b'\n'), 'archive CR', a.count(b'\r'), 'archive bytes', len(a))
# split board at '## R' boundaries keeping order
idx=[m.start() for m in re.finditer(rb'(?m)^## R\d+', b)]
print('records', [b[i:i+8].decode('utf-8','replace') for i in idx])
# two oldest = last two segments
cut=idx[-2]
tail=b[cut:]
head=b[:cut]
assert tail.startswith(b'## R')
print('archiving bytes', len(tail), 'lines', tail.count(b'\n'), 'first rec', tail[:20])
for p,name in ((BRD,'STATUS_BOARD.md'),(ARC,'BOARD_ARCHIVE.md')):
    dst=BASE+name+'.r278.'+TS+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
# append to archive (guarantee no CR introduced)
add = b'\n' + tail.replace(b'\r',b'')
open(ARC,'ab').write(add)
open(BRD,'wb').write(head)
b2=open(BRD,'rb').read(); a2=open(ARC,'rb').read()
print('after board lines', b2.count(b'\n'), 'CR', b2.count(b'\r'))
print('after archive CR', a2.count(b'\r'), 'bytes', len(a2), 'grew', len(a2)-len(a))
assert b2.count(b'\r')==0 and a2.count(b'\r')==2952
assert b2.count(b'\n')<=300
open(B+'_r278/m17_archive.txt','w').write('board lines %d\narchive CR %d bytes %d\n'%(b2.count(b'\n'),a2.count(b'\r'),len(a2)))
