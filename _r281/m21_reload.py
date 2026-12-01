import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
def refs(t):
    return [(a,m,o) for a,b,m,o in rows if re.search(r'(^|[\s,\[])'+re.escape(t)+r'($|[\s,\]])',o)]
for t in ['0x4791f0','0x4790b0','0x4790a0','0x406da0','0x406db0']:
    r=refs(t); print(f"## {t}: {len(r)}")
    for h in r[:20]: print("   ",h)
print("\n== vtable 0x7e4c30 refs + dwords ==")
print(refs('0x7e4c30')[:10])
import sys; sys.path.insert(0,'_r279')
from n_util import u32, rd
for off in range(0,0x18,4):
    print(hex(0x7e4c30+off), hex(u32(0x7e4c30+off)))
print("\n== 0x406d80..0x406dc0 ==")
for a,b,m,o in rows:
    if '406d80'<=a<='406dc0': print(a,b,m,o)
