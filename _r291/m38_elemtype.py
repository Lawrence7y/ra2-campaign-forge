import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
print("=== elements pushed into 0xa8da78: search 'mov [reg + idx*4], X' where reg <- [0xa8da78] within 6 ===")
found=[]
for i,a in enumerate(ks):
    if INS[a][0]!='mov': continue
    op=INS[a][1]
    if not op.endswith(', dword ptr [0xa8da78]'): continue
    reg=op.split(',')[0]
    for k in ks[i+1:i+9]:
        mn2,o2=INS[k]
        if mn2=='mov' and ', ' in o2:
            dst=o2.split(',')[0]
            if dst.startswith('dword ptr ['+reg) and '*4]' in dst:
                found.append((a,k,o2)); break
print("  sites:",len(found))
for f in found[:20]: print("   %08x -> %08x  %s"%f)
print()
print("=== what is stored: trace source of value in each site ===")
for a,k,o2 in found[:6]:
    i=bisect.bisect_left(ks,k)
    print(" -- site %08x"%k)
    for x in ks[max(0,i-10):i+3]: print("    %08x %s %s"%(x,INS[x][0],INS[x][1]))
print()
print("=== 0xa8da74 container: does 0x5c6120 destroy elements with 0x7c8b3d (operator delete) -> elements are heap objects ===")
print("  0x5c6134 call 0x7c8b3d with each element  => yes, each element is a separately allocated object")
print("  0x5c6148 call [edx+0xc] => vtable slot 3 of the vector = RemoveAll/Clear")
