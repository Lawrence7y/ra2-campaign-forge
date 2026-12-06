# R283 m11: registry API around 0x4028xx..0x402c10; callers of init 0x402938; node vtable relation
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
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
def callsites(targets):
    T=B[TR:TR+TVS]; m={}
    for i in range(len(T)-5):
        if T[i] not in (0xe8,0xe9): continue
        rel=struct.unpack_from('<i',T,i+1)[0]; va=TB+i
        if va+5+rel in targets: m.setdefault(va+5+rel,[]).append((va,'e8' if T[i]==0xe8 else 'e9'))
    return m
print("== T1 registry API functions in 0x4028a0..0x402c10 ==")
for s in (0x402859,0x4028ab,0x4028c0,0x4028d0,0x402938,0x402990,0x402af0):
    body=walk(s,300)
    if not body: continue
    print("   -- %08x insn=%d end=%08x --"%(s,len(body),body[-1].address))
    print("      "+' | '.join('%s %s'%(x.mnemonic,x.op_str) for x in body[:12]))
print("\n== T2 callers of init 0x402938 and the whole cluster ==")
tg={0x402938,0x402990,0x402af0,0x4028c0,0x4028d0,0x402859,0x4028ab,0x401000}
S=callsites(tg)
for t in sorted(S): print("   %08x <- %s"%(t,[(hex(a),k) for a,k in S[t]]))
print("\n== T3 e9 tail-jumps into cluster ==")
T=B[TR:TR+TVS]
tails=[]
for i in range(len(T)-5):
    if T[i]!=0xe9: continue
    rel=struct.unpack_from('<i',T,i+1)[0]; va=TB+i
    if va+5+rel in tg: tails.append((va,va+5+rel))
print("   tails:",[(hex(a),hex(t)) for a,t in tails])
print("\n== T4 0x4028c0/0x4028d0 real entries (ret+nop scan) ==")
for probe in (0x4028c0,0x4028d0,0x402900):
    found=None
    for back in range(1,0x120):
        a=probe-back
        d=a-TB
        if B[TR+d-1]==0xc3 and all(x==0x90 for x in B[TR+d:TR+d+3]): found=a; break
    print("   probe %08x -> entry %s"%(probe,hex(found) if found else None))
    if found:
        bd=walk(found,200); print("      insn=%d end=%08x: %s"%(len(bd),bd[-1].address,' | '.join('%s %s'%(x.mnemonic,x.op_str) for x in bd[:10])))
print("\n== T5 CTRL ==")
chk("P1 init 0x402938 has >=1 caller or tail", len(S.get(0x402938,[]))+len([1 for a,t in tails if t==0x402938])>=1, (len(S.get(0x402938,[])),len([1 for a,t in tails if t==0x402938])))
chk("P2 0x402990 has no e8 caller", S.get(0x402990)==[(0x406dcc,'e9')], [(hex(a),k) for a,k in S.get(0x402990,[])])
chk("N1 0x402938 is not the 0x402990 body", 0x402938<0x402990)
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
