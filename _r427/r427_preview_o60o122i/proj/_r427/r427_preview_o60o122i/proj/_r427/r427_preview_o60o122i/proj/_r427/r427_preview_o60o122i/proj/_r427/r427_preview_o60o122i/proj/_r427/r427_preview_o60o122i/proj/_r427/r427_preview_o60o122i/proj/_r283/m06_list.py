# R283 m06: identity of 0x815e98 list container + guard globals + region 0x4028d0..0x402990
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d; TRS=0x3e0000
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)
def ins(va,n=16):
    d=va-TB
    if d<0 or d+1>TRS: return None
    xs=list(det.disasm(B[TR+d:TR+d+n],va))
    return xs[0] if xs and xs[0].address==va else None
def walk(va,limit=600):
    out=[];cur=va
    while len(out)<limit:
        x=ins(cur)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): break
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM: break
        cur=x.address+x.size
    return out
def census(G):
    out=[]
    for va,sz,m,op in lite.disasm_lite(B[TR:TR+TVS],TB):
        if '0x%x'%G not in op: continue
        x=ins(va)
        if x is None: continue
        if not any(o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp==G for o in x.operands): continue
        w = x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base==0 and x.operands[0].mem.disp==G
        out.append((x.address,x.mnemonic,x.op_str,'W' if w else 'R'))
    return out
print("== T1 0x815e90..0x815ef0 dwords ==")
for a in range(0x815e90,0x815ef4,4):
    v=dw(a); nm=sec_of(v)[0] if v else None
    print("   [%08x] = %08x   (ptr->%s)"%(a,v,nm if v and nm else ''))
print("\n== T2 refs to neighbours ==")
for G in (0x815e98,0x815e9c,0x815ea0,0x815ea4,0x815ea8,0x815eb0,0x87dd88,0x87de24):
    r=census(G)
    print("   %08x : %d refs (%d W)"%(G,len(r),sum(1 for x in r if x[3]=='W')))
    for a,m,s,k in r[:8]: print("      %s %08x %-8s %s"%(k,a,m,s))
print("\n== T3 region 0x4028c0..0x4029a0 listing ==")
for x in walk(0x4028c0,200):
    print("   %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
    if x.address>0x4029a0: break
print("\n== T4 0x4073c0 full body (list-head validity helper) ==")
for x in walk(0x4073c0,40): print("   %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T5 CTRL ==")
chk("P1 [0x815e98]=0x87dd88 and [0x815e9c]=0x815ea0 (self-ref +8)", dw(0x815e98)==0x87dd88 and dw(0x815e9c)==0x815ea0, (hex(dw(0x815e98)),hex(dw(0x815e9c))))
chk("P2 pointer global has 0 code writes (static init only)", sum(1 for x in census(0x815e98) if x[3]=='W')==0)
chk("P3 0x815eb0 (base+0x18) refs >= 4", len(census(0x815eb0))>=4, len(census(0x815eb0)))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
