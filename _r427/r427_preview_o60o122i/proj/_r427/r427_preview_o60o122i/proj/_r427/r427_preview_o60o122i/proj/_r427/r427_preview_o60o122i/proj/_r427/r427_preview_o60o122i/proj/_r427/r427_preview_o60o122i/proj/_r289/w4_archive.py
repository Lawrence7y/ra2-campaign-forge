import os,hashlib
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
B='lead/next_re_20261117_r14/STATUS_BOARD.md'; A='lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
db=open(B,'rb').read(); da=open(A,'rb').read()
print("board CR=%d LF=%d ; archive CR=%d LF=%d"%(db.count(b'\r'),db.count(b'\n'),da.count(b'\r'),da.count(b'\n')))
assert db.count(b'\r')==0 and da.count(b'\r')==2952
TS='20261202T051500'
for p,blob in ((B,db),(A,da)):
    bak=os.path.join('R17_LEAD_BASELINE', os.path.basename(p)+'.r289arch_'+TS+'.bak')
    with open(bak,'xb') as f: f.write(blob)
    print("BAK",bak,len(blob),sha(bak)[:16])
lines=db.decode('utf8').split('\n')
idx=[i for i,l in enumerate(lines) if l.startswith('## ')]
# archive first two sections (R286 2026-12-01, R287 2026-12-01)
cut_end=idx[2]
moved=lines[0:cut_end]
rest=lines[cut_end:]
print("archiving %d lines (2 sections), keeping %d"%(len(moved),len(rest)))
with open(A,'ab') as f:
    f.write(('\n'.join(moved)).encode('utf8'))
    if not open(A,'rb').read().endswith(b'\n'): f.write(b'\n')
da2=open(A,'rb').read()
print("archive after CR=%d LF=%d"%(da2.count(b'\r'),da2.count(b'\n')))
assert da2.count(b'\r')==2952
with open(B,'wb') as f: f.write(('\n'.join(rest)).encode('utf8'))
db2=open(B,'rb').read()
print("board after CR=%d LF=%d"%(db2.count(b'\r'),db2.count(b'\n')))
assert db2.count(b'\r')==0
