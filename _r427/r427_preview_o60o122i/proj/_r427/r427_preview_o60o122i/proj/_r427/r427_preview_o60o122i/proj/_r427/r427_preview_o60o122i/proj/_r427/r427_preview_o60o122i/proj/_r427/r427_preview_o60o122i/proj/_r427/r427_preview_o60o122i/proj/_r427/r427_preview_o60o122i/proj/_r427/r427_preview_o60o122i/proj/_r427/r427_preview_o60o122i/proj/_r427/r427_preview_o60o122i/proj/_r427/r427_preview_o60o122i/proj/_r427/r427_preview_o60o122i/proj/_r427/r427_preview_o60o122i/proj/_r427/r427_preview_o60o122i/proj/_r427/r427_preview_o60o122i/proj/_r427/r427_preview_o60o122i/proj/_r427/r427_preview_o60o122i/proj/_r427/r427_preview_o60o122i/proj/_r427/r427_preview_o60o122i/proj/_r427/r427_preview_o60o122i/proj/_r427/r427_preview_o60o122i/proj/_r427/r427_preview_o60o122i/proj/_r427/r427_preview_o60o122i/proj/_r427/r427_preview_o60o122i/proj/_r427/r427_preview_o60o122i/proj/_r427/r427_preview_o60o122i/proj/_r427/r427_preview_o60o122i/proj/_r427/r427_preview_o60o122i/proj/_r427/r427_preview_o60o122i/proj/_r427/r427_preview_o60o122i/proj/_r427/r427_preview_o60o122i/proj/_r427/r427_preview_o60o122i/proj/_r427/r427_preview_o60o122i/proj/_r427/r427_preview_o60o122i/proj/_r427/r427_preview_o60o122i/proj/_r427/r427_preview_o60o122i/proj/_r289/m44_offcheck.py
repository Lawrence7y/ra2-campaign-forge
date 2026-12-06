import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis
print("=== HouseClass ctor: does it also write +0x108 / +0x258 / +0xe54 / +0x5704..0x5750 ? (indirect writes allowed) ===")
w=set()
for a,sz,mn,op in dis(0x4f54a0,0x2200):
    for m in re.finditer(r'\[(ebp|esi|edi) \+ (0x[0-9a-f]+)\]',op):
        v=int(m.group(2),16)
        if v in (0x108,0x258,0xe54,0x5704,0x5708,0x5714,0x5720,0x5750): w.add((v,a,mn,op))
    if a>0x4f6537: break
for v,a,mn,op in sorted(w): print("   +0x%-5x %08x %s %s"%(v,a,mn,op))
print("  (if empty, those offsets belong to a different pointee class)")
print("=== 0x4f54a0 also builds embedded containers: check 'lea esi,[ebp+0xNNN]' max ===")
mx=0
for a,sz,mn,op in dis(0x4f54a0,0x2200):
    m=re.search(r'\[ebp \+ (0x[0-9a-f]+)\]',op)
    if m: mx=max(mx,int(m.group(1),16))
    if a>0x4f6537: break
print("  max [ebp+off] referenced in ctor = 0x%x"%mx)
