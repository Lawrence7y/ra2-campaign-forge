import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
i=[k for k,(a,b,m,o) in enumerate(rows) if a=='530460'][0]
j=[k for k,(a,b,m,o) in enumerate(rows) if a=='531293'][0]
seg=rows[i:j]
exits=[a for a,b,m,o in seg if m=='ret']
writes={}
for a,b,m,o in seg:
    mm=re.match(r'dword ptr \[(0x8[0-9a-f]{5})\], (eax|ebp)$',o)
    if m=='mov' and mm: writes.setdefault(a,int(mm.group(1),16))
print("exits:",exits)
for e in exits:
    pre=sorted([(a,hex(v)) for a,v in writes.items() if a<e])
    print(f"\nEXIT {e}: globals written before = {len(pre)}")
    for a,v in pre: print("    ",a,v)
# rollback check: any call to a dtor-like target between write and exit?
print("\n== all calls between 0x530460 and last exit ==")
import collections
c=collections.Counter(o for a,b,m,o in seg if m=='call')
print(dict(c))
print("\n== 0x531240..0x531293 tail ==")
for a,b,m,o in seg:
    if a>='531240': print(a,b,m,o)
print("\n== 0x52c972..0x52c9c4 teardown block ==")
for a,b,m,o in rows:
    if '52c972'<=a<='52c9c4': print(a,b,m,o)
