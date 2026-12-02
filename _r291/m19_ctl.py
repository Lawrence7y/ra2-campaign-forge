import sys, struct, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,220); return s.split(b'\x00')[0].decode('latin1') if s else None
print("=== NEGATIVE CONTROL: is 0x665650 HouseClass? (vptr + alloc size) ===")
for a,sz,mn,op in dis(0x665650,0x60):
    print("  %08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== NEGATIVE CONTROL: 0x50a5c0 vs HouseClass: first 0x20 bytes ===")
for a,sz,mn,op in dis(0x50a5c0,0x20):
    print("  %08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== 0x687f10 loop1: any jump target between 0x687fce and 0x6880ad that skips the store? ===")
i=bisect.bisect_left(ks,0x687f5d)
for k in ks[i:]:
    mn,op=INS[k]
    if 0x687f5d<=k<=0x6880b4 and mn in ('jmp','jne','je','jg','jge','jl','jle','js','jns'):
        print("  %08x %s %s"%(k,mn,op))
    if k>0x6880b4: break
print()
print("=== 0x4752ad pending item: -1 as shift count ===")
i=bisect.bisect_left(ks,0x475280)
for k in ks[i:i+34]:
    print("  %08x %s %s"%(k,INS[k][0],INS[k][1]))
