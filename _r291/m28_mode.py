import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=40):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== writers of 0xa8b238 with value ===")
for k in ks:
    mn,op=INS[k]
    if mn=='mov' and ', ' in op and op.split(',')[0].rstrip()=='dword ptr [0xa8b238]':
        print("  %08x  %s"%(k,op))
print()
print("=== context of the 0-writers ===")
for w in (0x48cf94,0x52e10f):
    pass
zero=[k for k in ks if INS[k][0]=='mov' and INS[k][1].startswith('dword ptr [0xa8b238], ') ]
print("  total writers:",len(zero))
print("  0x48cf94 ctx:")
i=bisect.bisect_left(ks,0x48cf70)
for k in ks[i:i+18]: print("    %08x %s %s"%(k,INS[k][0],INS[k][1]))
print("  0x52dd61 ctx (mode 4 writer):")
i=bisect.bisect_left(ks,0x52dd40)
for k in ks[i:i+18]: print("    %08x %s %s"%(k,INS[k][0],INS[k][1]))
