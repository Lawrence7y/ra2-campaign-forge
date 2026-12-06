# R283 m17: lock CommandContainer singleton 0x87f658 = ctor/dtor pair 0x40bdca / 0x40be10 + two vtables
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
res=[]
def chk(n,c,got='',exp=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  got=%s exp=%s"%(got,exp) if exp!='' else ("  "+str(got) if got!='' else "")),flush=True)
def dec(va,n=16):
    d=va-TB
    if d<0 or d+1>TVS: return None
    xs=list(det.disasm(B[TR+d:TR+d+n],va))
    return xs[0] if xs and xs[0].address==va else None
def walk(va,limit=600):
    out=[];cur=va
    while len(out)<limit:
        x=dec(cur,16)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): break
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM and x.operands[0].imm<x.address: break
        cur=x.address+x.size
    return out
print("== T1 0x40be10 destructor ==")
D=walk(0x40be10,120)
for x in D: print("   %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T2 two vtables content (0x7e182c / 0x7e184c) ==")
for vt in (0x7e182c,0x7e184c):
    for i in range(6):
        v=dw(vt+i*4)
        print("   [%08x+%02x] = %08x  sec=%s"%(vt,i*4,v,sec_of(v)[0] if v else ''))
print("\n== T3 slots resolve to which functions ==")
def slot_body(vt,i):
    v=dw(vt+i*4)
    if not v: return None,None
    return v,walk(v,40)
for vt in (0x7e182c,0x7e184c):
    for i in range(0,5):
        v,bd=slot_body(vt,i)
        print("   vt %08x slot%d -> %s : %s"%(vt,i,hex(v) if v else None,' | '.join('%s %s'%(x.mnemonic,x.op_str) for x in bd[:6]) if bd else 'n/a'))
print("\n== T4 the 42 registration blocks: shape of first and last ==")
A=walk(0x532150,3000)
blocks=[x.address for x in A if x.mnemonic=='call' and x.operands[0].type==X86_OP_MEM]
print("   indirect call sites (%d): %s ... %s"%(len(blocks),[hex(b) for b in blocks[:3]],[hex(b) for b in blocks[-3:]]))
print("   first block:")
for x in A:
    if 0x532150<=x.address<=blocks[0]+6: print("     %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T5 objects registered (immediates stored into [eax]) ==")
regs=[]
for i,x in enumerate(A):
    if x.mnemonic=='call' and x.operands[0].type==X86_OP_MEM:
        # look back for mov dword ptr [eax], imm
        for y in reversed(A[max(0,i-60):i]):
            if y.mnemonic=='mov' and y.operands[0].type==X86_OP_MEM and y.operands[0].mem.disp==0 and y.operands[1].type==X86_OP_IMM:
                regs.append((y.address,y.operands[1].imm)); break
print("   registered type tags: %d, uniq %d"%(len(regs),len({t for _,t in regs})))
print("   first 10:",[(hex(a),hex(t)) for a,t in regs[:10]])
print("\n== CTRL ==")
chk("P1 dtor 0x40be10 sets vtable 0x7e184c at 0x40be18", any(x.address==0x40be18 and '0x7e184c' in x.op_str for x in D))
chk("P2 dtor zeroes 0x87f65c/0x87f665/0x87f660 but NOT 0x87f668 (count survives)",
    any(x.address==0x40be37 for x in D) and any(x.address==0x40be3d for x in D) and any(x.address==0x40be43 for x in D)
    and not any('0x87f668' in x.op_str for x in D), [ (hex(x.address),x.op_str) for x in D if '0x87f6' in x.op_str])
chk("P3 ctor 0x40bdca sets vtable 0x7e182c", any(x.address==0x40bded and '0x7e182c' in x.op_str for x in walk(0x40bdca,40)))
chk("P4 42 indirect call sites in 0x532150", len(blocks)==42, len(blocks), 42)
from collections import Counter
_c=Counter(t for _,t in regs)
_d={t:n for t,n in _c.items() if n>1}
chk("P5 42 registrations, 38 distinct type tags, only dup = 0x7eb84c x5",
    len(regs)==42 and len(_c)==38 and list(_d)==[0x7eb84c] and _d[0x7eb84c]==5,
    (len(regs),len(_c),{hex(k):v for k,v in _d.items()}))
chk("P5b the 5 shared-tag registrations are the last five blocks (0x5331xx..0x5333xx)",
    sorted(a for a,t in regs if t==0x7eb84c)==[0x533147,0x5331bb,0x53322f,0x5332a3,0x533317],
    [hex(a) for a,t in regs if t==0x7eb84c])
chk("N1 0x7e182c != 0x7e184c", 0x7e182c!=0x7e184c)
chk("N2 vtable slot0 differs between the two vtables", dw(0x7e182c)!=dw(0x7e184c), (hex(dw(0x7e182c) or 0),hex(dw(0x7e184c) or 0)))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
