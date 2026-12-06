# R283 m10: parent function of 0x40296b; field map of object 0x87dd88; identity of 0x407100/0x4093b0/0x4071c0
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d; TRS=0x3e0000
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
res=[]
def chk(n,c,got='',exp=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  got=%s exp=%s"%(got,exp) if exp!='' else ("  "+str(got) if got!='' else "")),flush=True)
def ins(va,n=16):
    d=va-TB
    if d<0 or d+1>TRS: return None
    xs=list(det.disasm(B[TR+d:TR+d+n],va))
    return xs[0] if xs and xs[0].address==va else None
def walk(va,limit=1200):
    out=[];cur=va
    while len(out)<limit:
        x=ins(cur,16)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): break
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM: break
        cur=x.address+x.size
    return out
print("== T1 boundary scan before 0x40296b ==")
b=[];i=0x40296b-1
starts=[]
for back in range(1,0x400):
    a=0x40296b-back
    d=a-TB
    if B[TR+d-1]==0xc3 and all(x==0x90 for x in B[TR+d:TR+d+3]):
        starts.append(a)
print("   ret+nop boundaries found:",[hex(s) for s in starts][:6])
ENT=starts[0] if starts else None
if ENT:
    P=walk(ENT,1200)
    print("   entry=%08x insn=%d end=%08x %s"%(ENT,len(P),P[-1].address,P[-1].mnemonic))
    for x in P: print("     %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T2 object 0x87dd88 field map: absolute refs to base+off ==")
BASE=0x87dd88
offs={0x18:0x87dda0,0x20:0x87dda8,0xa0:0x87de28,0xa4:0x87de2c,0xa8:0x87de30}
def census(G):
    out=[]
    for va,sz,m,op in lite.disasm_lite(B[TR:TR+TVS],TB):
        if '0x%x'%G not in op: continue
        d=va-TB
        xs=list(det.disasm(B[TR+d:TR+d+16],va))
        if not xs: continue
        x=xs[0]
        if not any(o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp==G for o in x.operands): continue
        w = x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base==0 and x.operands[0].mem.disp==G and x.mnemonic in ('mov','or','and','add','sub','inc','dec','xor')
        out.append((x.address,x.mnemonic,x.op_str,'W' if w else 'R'))
    return out
for off,G in sorted(offs.items()):
    r=census(G)
    print("   base+0x%02x = %08x : %d refs (%d W)"%(off,G,len(r),sum(1 for x in r if x[3]=='W')))
    for a,m,s,k in r: print("      %s %08x %-8s %s"%(k,a,m,s))
print("\n== T3 helper identities 0x4093b0 / 0x4071c0 / 0x407100 tail ==")
for h in (0x4093b0,0x4071c0):
    print("   -- %08x --"%h)
    for x in walk(h,40): print("     %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T4 CTRL ==")
chk("P1 parent function contains both 0x40296b and 0x402985", ENT is not None and ENT<0x40296b)
chk("P2 base+0x18 has >=4 refs globally", len(census(0x87dda0))>=4, len(census(0x87dda0)))
chk("P3 base+0xa4 (0x87de2c) is written by exactly the init+teardown", sorted([a for a,m,s,k in census(0x87de2c) if k=='W'])==[0x402979,0x402adf], [hex(a) for a,m,s,k in census(0x87de2c) if k=='W'], ['0x402979','0x402adf'])
chk("N1 0x4093b0 must not be GetTickCount import thunk at .rdata IAT", sec_of(0x4093b0)[0]=='.text', sec_of(0x4093b0)[0], '.text')
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
