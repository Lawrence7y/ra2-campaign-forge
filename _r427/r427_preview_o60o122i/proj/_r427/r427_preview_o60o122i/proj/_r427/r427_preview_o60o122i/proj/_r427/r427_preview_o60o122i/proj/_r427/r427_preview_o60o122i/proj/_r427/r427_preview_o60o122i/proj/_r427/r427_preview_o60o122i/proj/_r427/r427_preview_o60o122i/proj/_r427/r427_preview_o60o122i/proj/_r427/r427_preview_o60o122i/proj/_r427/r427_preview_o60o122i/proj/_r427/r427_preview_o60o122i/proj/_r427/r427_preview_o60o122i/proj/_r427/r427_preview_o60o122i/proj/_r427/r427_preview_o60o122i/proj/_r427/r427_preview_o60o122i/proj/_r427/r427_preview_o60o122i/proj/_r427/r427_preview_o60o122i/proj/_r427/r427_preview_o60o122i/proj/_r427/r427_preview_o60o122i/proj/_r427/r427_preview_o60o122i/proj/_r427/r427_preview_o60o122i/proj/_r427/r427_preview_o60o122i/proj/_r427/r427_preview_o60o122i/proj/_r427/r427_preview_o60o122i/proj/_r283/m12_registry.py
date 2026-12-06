# R283 m12: lock the 0x402940/0x402990/0x402af0 cluster semantics + 0x87f65x command container layout
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_ESP,X86_REG_EBP
TB=0x401000; TR=0x1000; TVS=0x3df38d; TRS=0x3e0000
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
res=[]
def chk(n,c,got='',exp=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  got=%s exp=%s"%(got,exp) if exp!='' else ("  "+str(got) if got!='' else "")),flush=True)
def ins(va,n=16):
    d=va-TB
    if d<0 or d+1>TRS: return None
    xs=list(det.disasm(B[TR+d:TR+d+n],va))
    return xs[0] if xs and xs[0].address==va else None
def walk(va,limit=900):
    out=[];cur=va
    while len(out)<limit:
        x=ins(cur,16)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): break
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM: break
        cur=x.address+x.size
    return out
def callers(targets):
    T=B[TR:TR+TVS]; m={}
    for i in range(len(T)-5):
        if T[i] not in (0xe8,0xe9): continue
        rel=struct.unpack_from('<i',T,i+1)[0]; va=TB+i
        if va+5+rel in targets: m.setdefault(va+5+rel,[]).append((va,'e8' if T[i]==0xe8 else 'e9'))
    return m
print("== T1 real entries: nop-padded starts ==")
def real_entry(probe,back_max=0x120):
    for back in range(1,back_max):
        a=probe-back; d=a-TB
        if B[TR+d-1]==0xc3 and all(x==0x90 for x in B[TR+d:TR+d+4]): return a
    return None
for p in (0x402940,0x402990,0x402af0,0x401000):
    print("   probe %08x -> entry %s"%(p,hex(real_entry(p)) if real_entry(p) else 'SELF'))
print("\n== T2 0x402940 init body (full) ==")
I=walk(0x402940,60)
for x in I: print("   %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T3 cluster callers ==")
S=callers({0x402940,0x402990,0x402af0})
for t in sorted(S): print("   %08x <- %s"%(t,[(hex(a),k) for a,k in S[t]]))
print("\n== T4 command container 0x87f658..0x87f670 static image ==")
for a in range(0x87f650,0x87f674,4):
    v=dw(a); print("   [%08x] = %08x  %s"%(a,v if v is not None else 0xffffffff, sec_of(v)[0] if v and sec_of(v)[0] else ''))
print("\n== T5 registration block shape (first block 0x532150..0x5321d8) ==")
for x in walk(0x532150,60):
    print("   %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
    if x.address>0x5321d8: break
print("\n== T6 CTRL ==")
chk("P1 0x402940 entry writes [0x815e98]+0x18 = 0", any(x.address==0x40295e and '0x18' in x.op_str for x in I))
chk("P2 0x402940 calls 0x4072c0 twice", sum(1 for x in I if x.mnemonic=='call' and x.op_str=='0x4072c0')==2, sum(1 for x in I if x.mnemonic=='call' and x.op_str=='0x4072c0'))
chk("P3 0x402940 calls 0x401000 once", sum(1 for x in I if x.mnemonic=='call' and x.op_str=='0x401000')==1)
chk("P4 0x402af0 called from 0x406bd4 and 0x406de9", [hex(a) for a,k in S.get(0x402af0,[])]==['0x406bd4','0x406de9'], [hex(a) for a,k in S.get(0x402af0,[])])
chk("P5 0x402940 has zero e8 callers and zero tails", 0x402940 not in S, S.get(0x402940))
chk("N1 0x87f658 static value is 0 (runtime-set)", dw(0x87f658)==0, hex(dw(0x87f658) or 0))
chk("N2 0x87f660 static value is 0", dw(0x87f660)==0, hex(dw(0x87f660) or 0))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
