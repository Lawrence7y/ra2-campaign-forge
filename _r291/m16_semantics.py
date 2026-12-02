import sys, struct, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=48):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
def ctx(a,b,af,label):
    print("--- %s @ %08x"%(label,a)); i=bisect.bisect_left(ks,a)
    for k in ks[max(0,i-b):i+af]:
        print("  %s %08x %s %s"%(('>>' if k==a else '  '),k,INS[k][0],INS[k][1]))
print("=== 0x50a5c0: name/side writes and caller 0x5f031a ===")
for k in ks:
    if 0x50a5c0<=k<=0x50a650 and INS[k][0] in ('mov','push','call'):
        op=INS[k][1]
        extra=''
        if op.startswith('0x'):
            try:
                s=cs(int(op,16),32)
                if s.isprintable(): extra='  ; %r'%s
            except: pass
        print("  %08x %s %s%s"%(k,INS[k][0],op,extra))
print()
ctx(0x5f031a,10,6,'caller of 0x50a5c0')
print()
print("=== 0x64c380 (clears +0x1ec) : literal/name writes ===")
for k in ks:
    if 0x64c380<=k<=0x64caa0 and INS[k][0] in ('push','call'):
        op=INS[k][1]; extra=''
        if op.startswith('0x'):
            try:
                s=cs(int(op,16),32)
                if s.isprintable(): extra='  ; %r'%s
            except: pass
        print("  %08x %s %s%s"%(k,INS[k][0],op,extra))
print()
print("=== 0x50b730 full body ===")
for a,sz,mn,op in dis(0x50b730,0x30):
    print("%08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== 0x5295f0: where is the returned byte local set (stores to [esp+0x2x]) ===")
i=bisect.bisect_left(ks,0x5295f0)
for k in ks[i:]:
    op=INS[k][1]
    if INS[k][0] in ('mov','test','setne','sete') and '[esp + 0x2' in op:
        print("  %08x %s %s"%(k,INS[k][0],op))
    if INS[k][0]=='ret': break
