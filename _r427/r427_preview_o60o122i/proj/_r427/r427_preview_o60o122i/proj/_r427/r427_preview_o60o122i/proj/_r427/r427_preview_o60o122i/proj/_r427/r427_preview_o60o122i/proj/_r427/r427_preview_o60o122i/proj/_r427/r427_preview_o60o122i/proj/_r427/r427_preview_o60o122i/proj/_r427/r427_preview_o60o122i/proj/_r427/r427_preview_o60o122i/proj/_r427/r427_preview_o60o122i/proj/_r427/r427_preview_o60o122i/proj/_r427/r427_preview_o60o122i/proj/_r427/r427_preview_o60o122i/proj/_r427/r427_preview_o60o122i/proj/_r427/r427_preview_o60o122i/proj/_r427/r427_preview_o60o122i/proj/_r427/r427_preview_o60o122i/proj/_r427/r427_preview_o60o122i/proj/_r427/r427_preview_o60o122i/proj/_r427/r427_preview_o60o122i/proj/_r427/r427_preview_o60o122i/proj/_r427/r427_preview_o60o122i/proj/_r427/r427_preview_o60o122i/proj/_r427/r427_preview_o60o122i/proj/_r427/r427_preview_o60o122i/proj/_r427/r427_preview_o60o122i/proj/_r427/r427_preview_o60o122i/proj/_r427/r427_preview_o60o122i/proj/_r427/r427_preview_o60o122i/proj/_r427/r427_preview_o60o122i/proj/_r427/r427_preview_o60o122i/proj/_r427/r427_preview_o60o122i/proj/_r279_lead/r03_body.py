import sys
sys.path.insert(0,'_r279')
from n_util import rd,u32,txt

insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}

print('=== A. full body of 0x52d9a0 (loader) ===')
i=idx[0x52d9a0]
while i<len(insns):
    a,b,m,o=insns[i]
    print('  %08x %-8s %s'%(a,m,o))
    i+=1
    if m=='ret': break

print()
print('=== B. all callers/jmps to 0x48cd91 ===')
for a,b,m,o in insns:
    if m in ('call','jmp') and o=='0x48cd91': print('  %08x %s'%(a,m))

print()
print('=== C. 4-byte refs to 0x48cd91 in whole file ===')
import struct
pat=struct.pack('<I',0x48cd91)
blob=open('ra2bench/gamemd.exe','rb').read()
p=0; hits=[]
while True:
    p=blob.find(pat,p)
    if p<0: break
    hits.append(p); p+=1
print('  file-offset hits:', ['%x'%h for h in hits])

print()
print('=== D. push 0xa8eb60 sites (all) ===')
for a,b,m,o in insns:
    if m=='push' and o=='0xa8eb60':
        j=idx[a]
        for k in range(max(0,j-2),min(len(insns),j+3)):
            aa,bb,mm,oo=insns[k]
            print('  %s %08x %-8s %s'%('>>' if aa==a else '  ',aa,mm,oo))
        print('  ---')
