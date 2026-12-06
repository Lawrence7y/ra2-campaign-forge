import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd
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
DIR=[];HAND=[];NONE=[]
regions=[]
for a,(mn,op) in sorted(INS.items()):
    if mn!='mov' or '+ 0x21c]' not in op: continue
    if op.startswith(('dword ptr [','byte ptr [','word ptr [')): continue
    if ', ' not in op: continue
    d,s=op.split(', ',1)
    if '+ 0x21c]' not in s: continue
    d=d.strip()
    if d not in R: continue
    hit=None
    for na,(nm,no) in step(a,8):
        if nm in ('call','ret'): break
        nz=no.replace(' ','')
        if ('['+d+']') in nz or ('['+d+'+') in nz or ('['+d+'-') in nz or ('['+d+'*') in nz:
            hit=(na,nm,no); break
        if nm in ('mov','lea','xor','pop','add','sub','and','or') and no.startswith(d+','):
            break
    if hit: DIR.append((a,op,hit))
    else:
        # handoff to ecx then call 0x50b6f0?
        h=None
        for na,(nm,no) in step(a,8):
            if nm=='mov' and no.strip()=='ecx, '+d:
                for nb,(nm2,no2) in step(na,4):
                    if nm2=='call':
                        if no2.strip()=='0x50b6f0': h=(na,nb,no2)
                        break
                break
            if nm in ('call','ret'): break
        (HAND if h else NONE).append((a,op,h))
print("loads into register: direct-deref %d / handoff->0x50b6f0 %d / neither %d"%(len(DIR),len(HAND),len(NONE)))
print("--- sample DIR (16) ---")
for a,op,h in DIR[:16]: print("  %08x %-40s -> %08x %s %s"%(a,op,h[0],h[1],h[2]))
print("--- sample NEITHER (10) ---")
for a,op,h in NONE[:10]: print("  %08x %s"%(a,op))
# verify 0x413f98
print("--- verified site 0x413f98 context ---")
from lib import dis
for x,sz,mn,op in dis(0x413f98,0x20):
    print("   %08x %-22s %s %s"%(x," ".join("%02x"%b for b in rd(x,sz)),mn,op))
