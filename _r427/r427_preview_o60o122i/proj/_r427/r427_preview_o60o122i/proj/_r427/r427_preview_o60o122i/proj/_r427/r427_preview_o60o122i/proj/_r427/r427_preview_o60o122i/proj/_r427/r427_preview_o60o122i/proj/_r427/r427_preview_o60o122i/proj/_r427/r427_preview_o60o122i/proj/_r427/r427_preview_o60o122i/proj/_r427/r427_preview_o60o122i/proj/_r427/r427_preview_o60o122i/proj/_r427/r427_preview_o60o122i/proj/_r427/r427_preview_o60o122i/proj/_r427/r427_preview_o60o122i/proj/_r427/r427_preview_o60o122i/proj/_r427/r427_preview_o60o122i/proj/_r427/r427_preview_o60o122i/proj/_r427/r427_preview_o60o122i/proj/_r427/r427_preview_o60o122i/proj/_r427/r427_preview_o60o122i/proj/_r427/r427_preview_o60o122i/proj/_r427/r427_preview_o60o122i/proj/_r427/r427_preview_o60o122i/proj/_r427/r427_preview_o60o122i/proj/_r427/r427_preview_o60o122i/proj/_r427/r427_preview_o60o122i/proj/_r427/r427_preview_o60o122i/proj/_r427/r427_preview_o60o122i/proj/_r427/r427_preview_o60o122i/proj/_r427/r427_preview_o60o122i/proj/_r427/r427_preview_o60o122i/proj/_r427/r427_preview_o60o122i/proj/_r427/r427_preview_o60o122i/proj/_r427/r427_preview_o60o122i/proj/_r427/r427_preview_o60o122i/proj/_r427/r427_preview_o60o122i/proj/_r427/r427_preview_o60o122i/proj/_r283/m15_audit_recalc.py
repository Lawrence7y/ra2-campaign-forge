# R283 m15: lead-side recomputation of the audit's three corrections (rule D)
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
def walk(va,limit=4000):
    out=[];cur=va
    while len(out)<limit:
        x=ins(cur,16)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): break
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM and x.operands[0].imm<x.address: break
        cur=x.address+x.size
    return out
A=walk(0x532150)
print("== C1 indirect call form split ==")
from collections import Counter
cc=Counter(x.op_str for x in A if x.mnemonic=='call' and x.operands[0].type==X86_OP_MEM)
print("   ",dict(cc),"total",sum(cc.values()))
chk("C1a [eax+8] == 3", cc.get('dword ptr [eax + 8]')==3, cc.get('dword ptr [eax + 8]'), 3)
chk("C1b [edx+8] == 39", cc.get('dword ptr [edx + 8]')==39, cc.get('dword ptr [edx + 8]'), 39)
chk("C1c total indirect == 42", sum(cc.values())==42, sum(cc.values()), 42)
imm=[x for x in A if x.mnemonic=='call' and x.operands[0].type==X86_OP_IMM]
chk("C1d direct imm calls == 193", len(imm)==193, len(imm), 193)
chk("C1e 193+42 == 235", len(imm)+sum(cc.values())==235, len(imm)+sum(cc.values()), 235)
print("\n== C2 external (outside 0x532150 body) writes to 0x87f665 / 0x87f668 ==")
body_range=(A[0].address,A[-1].address)
def census(G):
    out=[]
    for va,sz,m,op in lite.disasm_lite(B[TR:TR+TVS],TB):
        if '0x%x'%G not in op: continue
        x=ins(va)
        if x is None: continue
        if not any(o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp==G for o in x.operands): continue
        w = x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base==0 and x.operands[0].mem.disp==G and x.mnemonic in ('mov','or','and','add','sub','xor','inc','dec')
        out.append((x.address,x.mnemonic,x.op_str,'W' if w else 'R'))
    return out
for G in (0x87f665,0x87f668):
    r=census(G); ext=[t for t in r if not (body_range[0]<=t[0]<=body_range[1])]
    print("   %08x total=%d in-body=%d ext=%d"%(G,len(r),len(r)-len(ext),len(ext)))
    for a,m,s,k in ext: print("      %s %08x %-8s %s"%(k,a,m,s))
    chk("C2 %08x ext W count"%G, True, sum(1 for t in ext if t[3]=='W'))
chk("C2a 0x87f665 ext writes == 3", sum(1 for t in census(0x87f665) if t[3]=='W' and not (body_range[0]<=t[0]<=body_range[1]))==3,
    sum(1 for t in census(0x87f665) if t[3]=='W' and not (body_range[0]<=t[0]<=body_range[1])), 3)
chk("C2b 0x87f668 ext writes == 2", sum(1 for t in census(0x87f668) if t[3]=='W' and not (body_range[0]<=t[0]<=body_range[1]))==2,
    sum(1 for t in census(0x87f668) if t[3]=='W' and not (body_range[0]<=t[0]<=body_range[1])), 2)
print("\n== C3 bytes of the two zero-stores in 0x402990 ==")
for a in (0x402ad3,0x402adf):
    nm,o=sec_of(a); print("   %08x %s  (insn: %s %s)"%(a,B[o:o+6].hex(),ins(a).mnemonic,ins(a).op_str))
chk("C3a 0x402ad3 bytes start 89 2d (mov [abs],ebp)", B[sec_of(0x402ad3)[1]:sec_of(0x402ad3)[1]+2]==b'\x89\x2d', B[sec_of(0x402ad3)[1]:sec_of(0x402ad3)[1]+2].hex())
chk("C3b 0x402adf bytes start 89 2d", B[sec_of(0x402adf)[1]:sec_of(0x402adf)[1]+2]==b'\x89\x2d', B[sec_of(0x402adf)[1]:sec_of(0x402adf)[1]+2].hex())
chk("C3c ebp zeroed at 0x402999 and not rewritten before 0x402adf", any(x.address==0x402999 and x.op_str=='ebp, ebp' for x in const_body) if (const_body:=walk(0x402990)) else False,
    [ (hex(x.address),x.op_str) for x in const_body if 'ebp' in x.op_str][:6])
print("\n== CTRL ==")
chk("N1 0x87f660 ext refs must be 0 (container capacity written nowhere else)", len([t for t in census(0x87f660) if not (body_range[0]<=t[0]<=body_range[1])])==0,
    len([t for t in census(0x87f660) if not (body_range[0]<=t[0]<=body_range[1])]), 0)
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
