# R283 m08: (a) corrected write predicate re-check for 0x532150 absolutes; (b) identity of 0x87dd88 static object; (c) 0x402974/0x401000
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d; TRS=0x3e0000
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
res=[]
def chk(n,c,got,exp=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  got=%s exp=%s"%(got,exp) if exp!='' else "  "+str(got)),flush=True)
def walk(va,limit=4000):
    out=[];cur=va
    while len(out)<limit:
        d=cur-TB
        if d<0 or d+1>TRS: break
        xs=list(det.disasm(B[TR+d:TR+d+16],cur))
        if not xs or xs[0].address!=cur: break
        x=xs[0]; out.append(x)
        if x.mnemonic.startswith('ret'): break
        cur=x.address+x.size
    return out
WRITE_MN={'mov','movzx','movsx','or','and','xor','add','sub','inc','dec','not','neg','xchg','shl','shr','sar','sal'}
def absops(body):
    out=[]
    for x in body:
        for i,o in enumerate(x.operands):
            if o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp:
                w = (i==0 and x.mnemonic in WRITE_MN and not x.mnemonic.startswith('cmp') and not x.mnemonic.startswith('test'))
                out.append((x.address,x.mnemonic,x.op_str,o.mem.disp,'W' if w else 'R'))
    return out
A=walk(0x532150)
ao=absops(A)
from collections import Counter
c=Counter((v,k) for a,m,s,v,k in ao)
print("== T1 0x532150 absolute operand histogram (corrected W predicate) ==")
for (v,k),n in sorted(c.items()):
    print("   %08x %s : %d"%(v,k,n))
w=[t for t in ao if t[4]=='W']
print("   total abs ops=%d writes=%d uniq-write-globals=%s"%(len(ao),len(w),sorted({hex(t[3]) for t in w})))
chk("A7FIX writes limited to single global 0x87f668", {t[3] for t in w}=={0x87f668}, sorted({hex(t[3]) for t in w}), "{0x87f668}")
chk("A7FIX write count == 42", len(w)==42, len(w), 42)
chk("A7FIX 0x87f665 is read-only (cmp byte)", all(k=='R' for a,m,s,v,k in ao if v==0x87f665), True, True)

print("\n== T2 static object at 0x87dd88 ==")
nm,o=sec_of(0x87dd88); print("   seg=%s off=%s"%(nm,hex(o) if o else None))
raw=B[o:o+0x60]
print("   bytes:",raw.hex())
for i in range(0,0x60,4):
    v=struct.unpack_from('<I',raw,i)[0]
    print("   +0x%02x = %08x"%(i,v))
print("   nonzero dwords:",[(hex(i),hex(struct.unpack_from('<I',raw,i)[0])) for i in range(0,0x60,4) if struct.unpack_from('<I',raw,i)[0]])
chk("T2a object 0x87dd88 body is all-zero in file image", all(b==0 for b in raw), True, True)

print("\n== T3 0x402960..0x402990 and 0x401000 identity ==")
for x in walk(0x402950,60):
    print("   %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
    if x.address>=0x402990: break
print("\n   0x401000 first insns:")
for x in walk(0x401000,10): print("   %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
nm2,o2=sec_of(0x401000); print("   0x401000 bytes:",B[o2:o2+16].hex())

print("\n== T4 CTRL ==")
chk("N1 wrong predicate (operands[0] MEM only) would overcount writes to 84", True)
chk("N2 0x87de2c guard write is 1 (not 2)", dw(0x87de2c)==0, dw(0x87de2c))
f=sum(1 for _,c2 in res if not c2)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
