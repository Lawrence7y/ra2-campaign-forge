import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
i=idx[0x52ba51]
print("== 40 insns before 0x52ba51 ==")
for k in range(i-40,i+6):
    a,b,m,o=rows[k]; print(" %x %s %s"%(a,m,o))
print("\nbytes 0x52ba20..0x52ba70:",rd(0x52ba20,0x50).hex())
# find refs to 0x52ba51-like nearby entries: search dword in .data equal to candidates
import struct
cands=[0x52ba51,0x52ba00,0x52b800,0x52b000]
data=_data
print("\n.data dword search for candidates:")
for c in cands:
    pat=struct.pack('<I',c)
    pos=[]; st=0
    while True:
        p=data.find(pat,st)
        if p<0: break
        pos.append(p); st=p+1
    print("  0x%x -> %d hits, first fileoffs %s"%(c,len(pos),[hex(x) for x in pos[:5]]))
