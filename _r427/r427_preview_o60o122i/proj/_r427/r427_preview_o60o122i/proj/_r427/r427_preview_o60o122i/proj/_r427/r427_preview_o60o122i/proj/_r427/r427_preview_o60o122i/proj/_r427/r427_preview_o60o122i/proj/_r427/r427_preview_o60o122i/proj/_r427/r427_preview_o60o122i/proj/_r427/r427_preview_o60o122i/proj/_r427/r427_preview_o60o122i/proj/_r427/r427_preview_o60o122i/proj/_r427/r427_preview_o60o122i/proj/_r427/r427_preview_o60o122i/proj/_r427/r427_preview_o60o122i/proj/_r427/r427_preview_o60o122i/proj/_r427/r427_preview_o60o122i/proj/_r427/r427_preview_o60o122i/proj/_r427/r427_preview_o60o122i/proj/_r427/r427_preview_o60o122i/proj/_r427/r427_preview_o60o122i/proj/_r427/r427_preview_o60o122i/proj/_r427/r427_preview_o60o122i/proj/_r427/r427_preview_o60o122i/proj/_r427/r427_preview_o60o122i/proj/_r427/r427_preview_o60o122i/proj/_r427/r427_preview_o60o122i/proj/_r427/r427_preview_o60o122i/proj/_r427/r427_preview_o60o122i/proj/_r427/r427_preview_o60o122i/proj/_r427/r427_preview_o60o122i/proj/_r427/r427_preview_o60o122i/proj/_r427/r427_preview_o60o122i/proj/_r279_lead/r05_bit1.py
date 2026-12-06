import sys
sys.path.insert(0,'_r279')
from n_util import rd,u32
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}

def func_start(a):
    i=idx[a]
    while i>0:
        if insns[i-1][2]=='ret': return insns[i][0]
        i-=1
    return insns[0][0]

for s in (0x52dd08,0x52d9a0,0x52dcf7,0x48cf91):
    print('site %08x -> func start %08x'%(s,func_start(s)))
print()
print('=== body 0x52dce0..0x52dd60 ===')
i=idx[0x52dce0] if 0x52dce0 in idx else None
while i<len(insns) and insns[i][0]<0x52dd70:
    a,b,m,o=insns[i]; print('  %08x %-8s %s'%(a,m,o)); i+=1
print()
print('=== callers of func containing 0x52dd08 (%08x) ==='%func_start(0x52dd08))
fs=func_start(0x52dd08)
for a,b,m,o in insns:
    if m in ('call','jmp') and o=='0x%x'%fs: print('  %08x %s'%(a,m))
print()
print('=== all ops touching a8ed6b ===')
for a,b,m,o in insns:
    if 'a8ed6b' in o: print('  %08x %-8s %s'%(a,m,o))
print()
print('=== all ops touching a8e960 (b8-block sibling) ===')
for a,b,m,o in insns:
    if 'a8e960' in o: print('  %08x %-8s %s'%(a,m,o))
