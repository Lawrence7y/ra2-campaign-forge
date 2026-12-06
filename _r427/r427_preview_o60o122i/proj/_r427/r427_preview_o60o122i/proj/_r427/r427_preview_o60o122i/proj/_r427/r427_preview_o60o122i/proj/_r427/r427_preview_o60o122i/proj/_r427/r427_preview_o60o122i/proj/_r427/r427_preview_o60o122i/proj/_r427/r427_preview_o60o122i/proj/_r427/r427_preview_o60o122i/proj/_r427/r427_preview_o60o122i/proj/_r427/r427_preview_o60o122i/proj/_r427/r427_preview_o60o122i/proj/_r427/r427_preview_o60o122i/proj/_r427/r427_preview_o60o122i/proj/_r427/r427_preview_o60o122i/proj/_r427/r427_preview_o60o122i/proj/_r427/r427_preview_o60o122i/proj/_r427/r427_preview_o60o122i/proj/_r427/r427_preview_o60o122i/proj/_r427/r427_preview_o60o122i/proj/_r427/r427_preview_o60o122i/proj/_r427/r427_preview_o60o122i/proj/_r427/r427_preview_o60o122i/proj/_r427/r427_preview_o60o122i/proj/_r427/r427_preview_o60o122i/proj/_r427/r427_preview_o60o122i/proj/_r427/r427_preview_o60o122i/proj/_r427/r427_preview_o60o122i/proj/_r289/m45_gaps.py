import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis
TSV='_r281_lead/insn.tsv'
INS={}
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); INS[int(f[0],16)]=(f[2],f[3])
addrs=sorted(INS)
def step(a,k):
    i=bisect.bisect_right(addrs,a); out=[]
    while i<len(addrs) and len(out)<k:
        out.append((addrs[i],INS[addrs[i]])); i+=1
    return out
R=('eax','ebx','ecx','edx','esi','edi','ebp')
GAPS={0x108,0x258,0xe54,0x5704,0x5708,0x5714,0x5720,0x5750}
print("=== sample sites for each gap offset (first 3 each) ===")
for g in sorted(GAPS):
    got=[]
    for a,(mn,op) in sorted(INS.items()):
        if mn!='mov' or ', ' not in op: continue
        d,s=op.split(', ',1); d=d.strip()
        if d not in R or '+ 0x21c]' not in s or 'esp' in s: continue
        for na,(nm,no) in step(a,8):
            if nm in ('call','ret'): break
            if '+0x%x]'%g in no.replace(' ',''):
                got.append((a,na,nm,no))
                break
            if nm in ('mov','lea','xor','pop','add','sub','and','or') and no.startswith(d+','): break
        if len(got)>=3: break
    print("  +0x%x: %s"%(g,[("%08x -> %08x %s %s"%x) for x in got]))
print()
print("=== are these offsets known HouseClass-side (0x57xx family appears in 0x4452xx which is a different class)? ===")
for a in (0x44526c,0x445272,0x42e7ca,0x43f625):
    print("  %08x %s %s"%(a,INS[a][0] if a in INS else '?',INS[a][1] if a in INS else '?'))
