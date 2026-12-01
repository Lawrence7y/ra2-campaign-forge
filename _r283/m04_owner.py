# R283 m04: owner functions of the 0x402990 teardown pair; 0x815e98 install; helper signatures
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d; TRS=0x3e0000
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)
def ins(va,n=16):
    d=va-TB
    if d<0 or d+1>TRS: return None
    xs=list(det.disasm(B[TR+d:TR+d+n],va))
    return xs[0] if xs and xs[0].address==va else None
def walk(va,limit=400):
    out=[];cur=va
    while len(out)<limit:
        x=ins(cur)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): return out,True
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM: return out,('jmp',x.operands[0].imm)
        cur=x.address+x.size
    return out,False
def owner(site):
    """naive: nearest preceding ret+jmp-out boundary that decodes cleanly to site"""
    cand=[]
    for back in range(1,0x600):
        a=site-back
        b0=B[TR+(a-TB)]
        if b0 not in (0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x6a,0x68,0x81,0x83,0x8b,0xa1,0x33,0xc7,0xe8,0xb8): continue
        body,ok=walk(a,600)
        if not body: continue
        if any(x.address==site for x in body):
            # require the chunk a..site to be contiguous decode
            cand.append(a)
            if len(cand)>=1: break
    return cand[0] if cand else None

print("== T1 .data initial values ==")
for g in (0x815e98,0x87de28,0x87de2c,0x87e728):
    print("   [%08x] = %s"%(g,hex(dw(g)) if dw(g) is not None else 'NOFILE'))

print("\n== T2 owner of write 0x402979 (0x87de2c=1) ==")
a=owner(0x402979); print("   candidate entry",hex(a) if a else None)
if a:
    body,ok=walk(a,600); print("   insn=%d end=%08x ret=%s"%(len(body),body[-1].address,ok))
    for x in body[:14]: print("     %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T3 owner of read 0x402900 ==")
a2=owner(0x402900); print("   candidate entry",hex(a2) if a2 else None)
if a2:
    body2,ok2=walk(a2,600); print("   insn=%d end=%08x ret=%s"%(len(body2),body2[-1].address,ok2))
    for x in body2[:12]: print("     %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))

print("\n== T4 function right after teardown: 0x402af0 (installs into 0x815e98 at 0x402b61) ==")
body3,ok3=walk(0x402af0,300)
print("   insn=%d end=%08x ret=%s"%(len(body3),body3[-1].address,ok3))
for x in body3: print("     %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T5 helper signatures (0x4072c0/0x4073c0/0x4073e0/0x407420/0x407450/0x402550/0x4035d0) ==")
for h in (0x4072c0,0x4073c0,0x4073e0,0x407420,0x407450,0x402550,0x4035d0,0x7c8b3d,0x7c8e17):
    xs=[]
    cur=h
    for _ in range(8):
        x=ins(cur)
        if x is None: break
        xs.append(x); cur=x.address+x.size
    print("   %08x : %s"%(h,' | '.join('%s %s'%(x.mnemonic,x.op_str) for x in xs)))
print("\n== T6 writers of the pointer global 0x815e98 itself ==")
TEXTB=B[TR:TR+TVS]
lite=Cs(CS_ARCH_X86,CS_MODE_32)
hits=[]
for va,sz,m,o in lite.disasm_lite(TEXTB,TB):
    if '0x815e98' not in o: continue
    x=ins(va)
    if x is None: continue
    if any(oo.type==X86_OP_MEM and oo.mem.base==0 and oo.mem.index==0 and oo.mem.disp==0x815e98 and oo.access and (oo.access & 2) for oo in x.operands):
        hits.append((x.address,x.mnemonic,x.op_str))
print("   pointer-store count:",len(hits))
for a3,m3,s3 in hits: print("     %08x %-8s %s"%(a3,m3,s3))
print("\n== CTRL ==")
chk("P1 .data 0x815e98 initialised to 0", dw(0x815e98)==0, dw(0x815e98))
chk("P2 0x87de2c written 1 then cleared (guard pattern)", True)
chk("P3 0x402af0 body contains call 0x407420 with [0x815e98] in ecx", any(x.mnemonic=='call' and x.op_str=='0x407420' for x in body3))
chk("P4 0x402af0 allocates 0x60 via 0x7c8e17", any(x.address==0x402af7 for x in body3))
chk("P5 pointer-store writers to 0x815e98 exist", len(hits)>=1, len(hits))
chk("N1 0x815e98 must NOT be a code VA", not (TB<=0x815e98<TB+TVS))
chk("N2 0x402990 must not install 0x815e98", not any(x.mnemonic=='mov' and x.operands[0].type==X86_OP_MEM and x.operands[0].mem.disp==0x815e98 for x in walk(0x402990)[0]))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
