import sys, struct, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=60):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== strings 0x824e38/0x824e40/0x824e28 ===")
for va in (0x824e28,0x824e38,0x824e40,0x824e48):
    print("  %08x : %r" % (va, cs(va)))
print()
print("=== callers of 0x500b40 (house INI load) ===")
cal=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x500b40']
print("  n=%d :"%len(cal), ' '.join('%x'%a for a in cal))
print()
print("=== callers of 0x50a5c0 / 0x64c380 ===")
for f in ('0x50a5c0','0x64c380'):
    cal=[a for a in ks if INS[a][0]=='call' and INS[a][1]==f]
    print("  %s n=%d :"%(f,len(cal)), ' '.join('%x'%a for a in cal[:12]))
print()
print("=== 0x500b40 insn.tsv view 0x500c40..0x500d60 (rest of INI reads) ===")
i=bisect.bisect_left(ks,0x500c40)
for k in ks[i:i+60]:
    print("  %08x %s %s"%(k,INS[k][0],INS[k][1]))
