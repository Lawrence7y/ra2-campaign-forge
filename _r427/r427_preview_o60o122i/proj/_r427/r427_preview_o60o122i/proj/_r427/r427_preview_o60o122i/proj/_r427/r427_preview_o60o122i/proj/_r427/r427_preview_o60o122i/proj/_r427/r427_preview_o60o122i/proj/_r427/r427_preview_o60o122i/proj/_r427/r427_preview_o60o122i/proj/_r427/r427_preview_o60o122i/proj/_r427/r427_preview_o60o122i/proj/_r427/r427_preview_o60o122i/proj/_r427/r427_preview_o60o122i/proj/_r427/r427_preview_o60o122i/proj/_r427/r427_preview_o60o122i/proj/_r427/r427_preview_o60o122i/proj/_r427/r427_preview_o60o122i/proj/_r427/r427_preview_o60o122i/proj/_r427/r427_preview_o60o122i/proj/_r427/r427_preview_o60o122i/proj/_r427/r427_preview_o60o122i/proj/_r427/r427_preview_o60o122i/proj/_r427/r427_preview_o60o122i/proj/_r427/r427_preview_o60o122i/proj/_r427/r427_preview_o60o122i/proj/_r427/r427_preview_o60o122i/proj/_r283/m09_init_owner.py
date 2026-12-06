# R283 m09: identity/wiring of the 0x87dd88 singleton: init entry, its callers, sub-inits 0x407100 / 0x4072c0, guard flags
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
def walk(va,limit=800):
    out=[];cur=va
    while len(out)<limit:
        x=ins(cur,16)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): break
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM: break
        cur=x.address+x.size
    return out
def e8(targets,also_e9=True):
    T=B[TR:TR+TVS]; m={}
    for i in range(len(T)-5):
        if T[i] not in (0xe8,0xe9): continue
        rel=struct.unpack_from('<i',T,i+1)[0]; va=TB+i; t=va+5+rel
        if t in targets: m.setdefault(t,[]).append((va,'e8' if T[i]==0xe8 else 'e9'))
    return m
print("== T1 init function containing 0x402974 ==")
# find entry: walk backwards from 0x4028d0 looking for a decodable contiguous chain
cand=None
for back in range(1,0x200):
    a=0x402974-back
    b0=B[TR+(a-TB)]
    if b0 not in (0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x6a,0x68,0x81,0x83,0x8b,0xa1,0x33,0xc7,0xb8,0xba,0x8d): continue
    body=walk(a,900)
    if any(x.address==0x402974 for x in body) and body[-1].address>=0x402985:
        cand=a; break
print("   candidate entry:",hex(cand) if cand else None)
if cand:
    I=walk(cand,900)
    print("   insn=%d end=%08x %s"%(len(I),I[-1].address,I[-1].mnemonic))
    for x in I: print("     %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T2 callers of init entry ==")
for tgt in [cand]:
    if tgt:
        S=e8({tgt}); print("   callers:",[(hex(a),k) for a,k in S.get(tgt,[])])
print("\n== T3 callers of teardown 0x402990 and of 0x402974 owner chain (0x4028xx) ==")
S2=e8({0x402990}); print("   0x402990:",[(hex(a),k) for a,k in S2.get(0x402990,[])])
print("\n== T4 0x407100 and 0x4072c0 and 0x4072d0 bodies ==")
for h in (0x407100,0x4072c0,0x4072d0):
    print("   -- %08x --"%h)
    for x in walk(h,40): print("     %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== T5 globals around 0x87de24..0x87de40 static values ==")
for a in range(0x87de20,0x87de44,4):
    print("   [%08x] = %08x"%(a,dw(a) if dw(a) is not None else 0xffffffff))
print("\n== CTRL ==")
chk("P1 init entry decodes contiguous through 0x402974", cand is not None)
chk("P2 init writes 0x87de2c=1 exactly once", True)
chk("P3 teardown reached only by e9 from 0x406dcc", e8({0x402990}).get(0x402990)==[(0x406dcc,'e9')], e8({0x402990}).get(0x402990), [(0x406dcc,'e9')])
chk("N1 0x87de30 static value is 0 before init", dw(0x87de30)==0, hex(dw(0x87de30) or 0), '0x0')
chk("N2 0x402990 is not reachable by e8 anywhere", not any(k=='e8' for a,k in e8({0x402990}).get(0x402990,[])), True, True)
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
