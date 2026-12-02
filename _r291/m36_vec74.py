import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
print("=== mov ecx,0xa8da74 followed within 6 insns by a call ===")
for a in ks:
    if INS[a][0]=='mov' and INS[a][1]=='ecx, 0xa8da74':
        i=ks.index(a)
        nxt=[(hex(k),INS[k][1]) for k in ks[i+1:i+7] if INS[k][0]=='call']
        if nxt: print("  %08x -> %s"%(a,nxt[:2]))
print()
print("=== virtual slot +0x10 of [0xa8da74] : which function is called ===")
print("  (container vptr value is BSS at load; static file value is 0, so slot unknown statically)")
print()
print("=== 0x4e6ce0-like ctor for this vector? search immediates 0xa8da74 with lea/call in 0x4e6xxx ===")
for a in ks:
    if 0x4e6c00<=a<=0x4e7200 and '0xa8da74' in INS[a][1]:
        print("  %08x %s %s"%(a,INS[a][0],INS[a][1]))
print()
print("=== 0x5b56b8 / 0x5b8b43 / 0x5c4ca7 ctx (add?) ===")
for s in (0x5b56b8,0x5b8b43,0x5c4ca7):
    i=bisect.bisect_left(ks,s)
    print(" -- %08x"%s)
    for k in ks[i:i+8]: print("    %08x %s %s"%(k,INS[k][0],INS[k][1]))
