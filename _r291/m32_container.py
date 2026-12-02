import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=40):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== who initialises container 0xa8da74 / 0xa8da78 / 0xa8da84 ===")
for g in ('0xa8da74','0xa8da78','0xa8da84','0xa8da80','0xa8da88'):
    sites=[a for a in ks if g in INS[a][1]]
    print("  %s sites=%d"%(g,len(sites)))
for g in ('0xa8da74',):
    for a in ks:
        if g in INS[a][1] and INS[a][0] in ('mov','lea','push'):
            print("   %08x %s %s"%(a,INS[a][0],INS[a][1]))
print()
print("=== writes into the array pointed by [0xa8da78] (pattern mov [reg + idx*4], X after mov reg,[0xa8da78]) ===")
idx=[i for i,a in enumerate(ks) if INS[a][1]=='eax, dword ptr [0xa8da78]' or INS[a][1]=='ecx, dword ptr [0xa8da78]' or INS[a][1]=='edx, dword ptr [0xa8da78]']
print("  loads of 0xa8da78 into reg:",len(idx))
for i in idx[:200]:
    a=ks[i]; reg=INS[a][1].split(',')[0]
    for k in ks[i+1:i+8]:
        mn,op=INS[k]
        if mn=='mov' and ', ' in op and op.split(',')[0].strip().startswith(('dword ptr ['+reg,'word ptr ['+reg)):
            if '* 4]' in op.split(',')[0] or '+ 0x' in op.split(',')[0]:
                print("   %08x -> %08x  %s"%(a,k,op)); break
