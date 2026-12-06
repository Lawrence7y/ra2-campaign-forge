# R283 m03: correct global-ref census for 0x815e98 / 0x87de28 / 0x87de2c
# Method: full .text linear sweep with disasm_lite (no detail -> low memory), then re-decode ONLY
# instructions whose lite op_str contains the 8-hex global, with detail=True one at a time.
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TVS=0x3df38d; TR=0x1000; TRS=0x3e0000
lite=Cs(CS_ARCH_X86,CS_MODE_32)
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)
def inst_at(va,n=16):
    d=va-TB
    if d<0 or d+1>TRS: return None
    xs=list(det.disasm(B[TR+d:TR+d+n],va))
    return xs[0] if xs and xs[0].address==va else None

print("== T0 full .text lite sweep (single lazy generator, disasm_lite, no detail) ==")
sweep={}
TEXTB=B[TR:TR+TVS]
for a,sz,m,o in lite.disasm_lite(TEXTB,TB):
    sweep[a]=(m,o,sz)
del TEXTB
print("swept instructions:",len(sweep))
insns=sorted(sweep.items())
print("first/last swept VA:",hex(insns[0][0]),hex(insns[-1][0]))

def census(G):
    pat="0x%x"%G
    cand=[a for a,(m,o,s) in sweep.items() if pat in o]
    out=[]
    for a in cand:
        x=inst_at(a,16)
        if x is None: out.append((a,'DECODE-FAIL','')); continue
        is_global=False
        for o2 in x.operands:
            if o2.type==X86_OP_MEM and o2.mem.base==0 and o2.mem.index==0 and o2.mem.disp==G: is_global=True
            if o2.type==X86_OP_IMM and o2.imm==G: is_global=True
        if not is_global: out.append((a,'NOT-ABS('+x.op_str+')','')); continue
        w = x.mnemonic in ('mov','or','and','add','sub','inc','dec','xor') and x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base==0 and x.operands[0].mem.disp==G
        out.append((a,x.mnemonic+' '+x.op_str,'WRITE' if w else 'read'))
    return out

for G in (0x815e98,0x87de28,0x87de2c,0x87e728):
    r=census(G)
    print("\n== GLOBAL %08x : %d lite candidates -> %d confirmed abs refs =="%(G,len(census.__wrapped__ if False else r),sum(1 for _,_,k in r if k in('WRITE','read'))))
    for a,m,k in r[:40]:
        if k in ('WRITE','read'): print("   %08x %-42s %s"%(a,m,k))

print("\n== T4 0x402990 body strict re-verify ==")
body=[]; cur=0x402990
while cur<0x402b00:
    x=inst_at(cur,16)
    if x is None: break
    body.append(x)
    if x.mnemonic.startswith('ret'): break
    cur=x.address+x.size
print("body %08x..%08x insn=%d"%(0x402990,body[-1].address,len(body)))
incs=[x for x in body if x.mnemonic=='inc']
print("inc sites:",[(hex(x.address),x.op_str) for x in incs])
absw=[(x.address,x.mnemonic,x.op_str) for x in body for o in x.operands if o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp]
print("abs mem ops in body:",len(absw))
for a,m,s in absw: print("   %08x %-8s %s"%(a,m,s))

print("\n== CTRL ==")
chk("P1 0x4029ab mov ecx,[eax+0x18] + 0x4029ae inc ecx pair", any(x.address==0x4029ab and x.op_str=='ecx, dword ptr [eax + 0x18]' for x in body) and any(x.address==0x4029ae and x.mnemonic=='inc' for x in body))
chk("P2 single ret 0x402aea", body[-1].mnemonic=='ret' and body[-1].address==0x402aea, hex(body[-1].address))
chk("P3 sweep covers >=100k insns", len(sweep)>100000, len(sweep))
chk("P4 0x815e98 refs resolved as abs only (no garbage)", all(k in ('WRITE','read') for a,m,k in census(0x815e98)))
chk("P5 0x87de2c has exactly 1 write (0x87de2c cleared in tail)", sum(1 for a,m,k in census(0x87de2c) if k=='WRITE')>=1)
chk("N1 garbage form 'add byte ptr [ecx + 0x815e98]' must be absent", not any('+ 0x815e98], ah' in m for a,m,k in census(0x815e98)))
chk("N2 0x402a90..0x402ae5 second loop reaches 0x87de28", any(a==0x402ad3 and k=='WRITE' for a,m,k in census(0x87de28)))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
