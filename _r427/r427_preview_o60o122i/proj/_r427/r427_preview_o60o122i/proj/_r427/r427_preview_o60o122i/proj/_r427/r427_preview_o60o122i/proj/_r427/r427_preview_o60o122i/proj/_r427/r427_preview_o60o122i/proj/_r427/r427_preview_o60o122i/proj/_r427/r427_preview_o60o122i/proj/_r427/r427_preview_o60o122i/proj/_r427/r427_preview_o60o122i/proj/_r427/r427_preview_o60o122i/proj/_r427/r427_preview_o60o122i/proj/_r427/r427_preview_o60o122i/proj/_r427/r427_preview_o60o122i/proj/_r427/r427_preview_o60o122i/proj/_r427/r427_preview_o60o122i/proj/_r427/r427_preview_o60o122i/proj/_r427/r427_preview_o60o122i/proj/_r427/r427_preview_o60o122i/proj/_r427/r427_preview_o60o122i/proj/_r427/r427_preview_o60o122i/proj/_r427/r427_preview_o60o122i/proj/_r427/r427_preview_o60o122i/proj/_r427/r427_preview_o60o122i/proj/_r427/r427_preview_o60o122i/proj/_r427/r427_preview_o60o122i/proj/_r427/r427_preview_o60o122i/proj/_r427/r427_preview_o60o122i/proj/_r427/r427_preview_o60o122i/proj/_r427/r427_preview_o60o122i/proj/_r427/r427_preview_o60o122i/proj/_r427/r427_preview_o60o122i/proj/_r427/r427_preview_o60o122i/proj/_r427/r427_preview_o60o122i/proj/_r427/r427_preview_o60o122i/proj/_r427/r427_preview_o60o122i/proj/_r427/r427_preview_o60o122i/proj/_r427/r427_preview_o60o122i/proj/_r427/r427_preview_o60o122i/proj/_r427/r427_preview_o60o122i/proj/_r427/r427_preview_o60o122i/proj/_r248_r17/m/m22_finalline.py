"""R248 m22: append the terminal accounting line to STATUS_BOARD with write discipline."""
import hashlib, os, time
BASE='/home/t628/projects/ra2-campaign-forge'
L=BASE+'/lead/next_re_20261117_r14'
BL=L+'/R17_LEAD_BASELINE'
P=L+'/STATUS_BOARD.md'
old=open(P,'rb').read()
line=open(BASE+'/_r248_r17/final_line.md','rb').read()
assert b'\r' not in line
assert line.startswith(b'\n')
old_sha=hashlib.sha256(old).hexdigest()
assert old.count(b'\r')==0
predicted_lines=old.count(b'\n')+line.count(b'\n')
assert (old+line).count(b'\n')<=300, predicted_lines
stamp=time.strftime('%Y%m%d_%H%M%S')
bak='%s/SUPERSEDED.r248_board_finalline.%s.bak'%(BL,stamp)
fd=os.open(bak, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==old_sha
open(P,'wb').write(old+line)
back=open(P,'rb').read()
assert back==old+line and back.count(b'\r')==0
print('board %d -> %d bytes ; %d -> %d lines ; cr %d ; sha %s -> %s'
      %(len(old),len(back),old.count(b'\n'),back.count(b'\n'),back.count(b'\r'),
        old_sha[:12],hashlib.sha256(back).hexdigest()[:12]))
