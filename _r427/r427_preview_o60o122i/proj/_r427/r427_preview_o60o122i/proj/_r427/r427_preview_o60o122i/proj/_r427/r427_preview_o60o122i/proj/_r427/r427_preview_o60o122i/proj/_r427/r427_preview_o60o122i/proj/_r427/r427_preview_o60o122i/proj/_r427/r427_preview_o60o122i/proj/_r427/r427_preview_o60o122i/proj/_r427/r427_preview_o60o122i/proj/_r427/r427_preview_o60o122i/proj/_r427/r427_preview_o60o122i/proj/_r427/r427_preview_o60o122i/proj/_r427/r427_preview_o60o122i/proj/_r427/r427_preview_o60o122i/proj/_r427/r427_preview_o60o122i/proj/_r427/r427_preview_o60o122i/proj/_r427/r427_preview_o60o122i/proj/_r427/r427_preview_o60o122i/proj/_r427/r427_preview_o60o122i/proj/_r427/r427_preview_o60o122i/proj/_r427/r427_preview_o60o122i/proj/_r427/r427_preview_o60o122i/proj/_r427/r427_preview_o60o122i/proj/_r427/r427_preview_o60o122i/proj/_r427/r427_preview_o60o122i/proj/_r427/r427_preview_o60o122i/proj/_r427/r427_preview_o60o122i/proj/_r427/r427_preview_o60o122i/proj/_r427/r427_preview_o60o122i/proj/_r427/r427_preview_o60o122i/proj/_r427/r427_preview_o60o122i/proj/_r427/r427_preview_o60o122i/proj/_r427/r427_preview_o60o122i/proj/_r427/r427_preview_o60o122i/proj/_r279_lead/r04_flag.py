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

print('=== A. six writers of 0xa8d5f8, +-8 insns ===')
for s in (0x48cf9a,0x52dc3b,0x52dd2a,0x52e96a,0x52f9f2,0x52dd10):
    j=idx[s]
    print('--- %08x ---'%s)
    for k in range(max(0,j-8),min(len(insns),j+4)):
        a,b,m,o=insns[k]
        print('  %s %08x %-8s %s'%('>>' if a==s else '  ',a,m,o))

print()
print('=== B. every read of 0xa8d5f8 in whole .text with opcode ===')
hits=[(a,b,m,o) for a,b,m,o in insns if 'a8d5f8' in o]
print('  count=%d'%len(hits))
for a,b,m,o in hits: print('  %08x %-8s %s'%(a,m,o))

print()
print('=== C. imm 0xa8d5f8 byte-level occurences outside instruction stream ===')
pat=struct.pack('<I',0xa8d5f8)
blob=open('ra2bench/gamemd.exe','rb').read()
p=0;f=[]
while True:
    p=blob.find(pat,p)
    if p<0:break
    f.append(p);p+=1
print('  file offsets=%d'%len(f),['%x'%x for x in f[:10]])
