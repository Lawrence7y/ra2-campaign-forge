import sys,re
sys.path.insert(0,'_r279')
from n_util import rd,u32,dis
P='_r281/insn2.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
print("== bytes at 0x5b43e0 / 0x5b43f0 / 0x7c8b3d ==")
for va in (0x5b43e0,0x5b43f0):
    print(hex(va), rd(va,8).hex())
print("\n== function start of CACHE/LOCAL loader: scan back from 0x530290 ==")
i=ix['530290']
for a,b,m,o in rows[i-40:i]:
    print(a,b,m,o)
