import sys,struct
sys.path.insert(0,'_r279')
from n_util import rd,u32
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}

print('=== A. jump table at 0x52eb58 (esi+1 <= 0x12 => 19 entries) ===')
for k in range(19):
    v=u32(0x52eb58+k*4)
    ins='?'
    if v in idx: ins='%s %s'%(insns[idx[v]][2],insns[idx[v]][3])
    print('  idx %2d (esi=0x%02x) -> %08x   %s'%(k,k-1,v,ins))

print()
print('=== B. a8ed6b writers ===')
for a,b,m,o in insns:
    if 'a8ed6b' in o: print('  %08x %-8s %s'%(a,m,o))

print()
print('=== C. which cases set bit0/bit1/bit2 ===')
for a,b,m,o in insns:
    if 'a8d5f8' in o and m=='mov' and o.startswith('dword ptr [0xa8d5f8]'):
        print('  WRITE %08x %s'%(a,o))
print()
print('=== D. 0x52e5e3 region (skip target) ===')
for a,b,m,o in insns:
    if 0x52e5e3<=a<0x52e610: print('  %08x %-8s %s'%(a,m,o))
