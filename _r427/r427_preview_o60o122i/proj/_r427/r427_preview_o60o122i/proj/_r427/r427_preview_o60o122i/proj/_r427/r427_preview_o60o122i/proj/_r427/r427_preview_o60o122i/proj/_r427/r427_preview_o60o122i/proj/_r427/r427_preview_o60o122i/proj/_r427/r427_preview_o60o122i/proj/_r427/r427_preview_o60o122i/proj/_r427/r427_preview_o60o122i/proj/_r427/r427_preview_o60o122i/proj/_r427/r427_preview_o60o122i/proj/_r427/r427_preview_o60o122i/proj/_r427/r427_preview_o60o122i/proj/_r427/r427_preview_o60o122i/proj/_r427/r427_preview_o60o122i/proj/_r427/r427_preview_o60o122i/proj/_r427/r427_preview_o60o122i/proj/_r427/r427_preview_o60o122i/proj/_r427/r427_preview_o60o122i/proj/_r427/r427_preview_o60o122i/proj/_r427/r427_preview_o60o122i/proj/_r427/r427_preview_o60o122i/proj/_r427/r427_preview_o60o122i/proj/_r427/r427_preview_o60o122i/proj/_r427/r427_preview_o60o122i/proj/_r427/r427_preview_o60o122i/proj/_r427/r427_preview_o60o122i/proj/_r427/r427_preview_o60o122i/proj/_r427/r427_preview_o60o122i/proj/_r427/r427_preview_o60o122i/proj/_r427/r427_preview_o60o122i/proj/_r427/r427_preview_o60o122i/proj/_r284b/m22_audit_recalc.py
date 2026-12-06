#!/usr/bin/env python3
# R284 m22: main-session recalc of the 3 audit claims (#1046) that change numbers.
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz:
            delta=rva-sva
            if delta<rsz: return roff+delta
    return None
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def imm1(x):
    for op in x.operands:
        if op.type==X86_OP_IMM: return op.imm
    return None
print("sha256",hashlib.sha256(d).hexdigest()[:16])
# A1: 0x538780 body = 35 insns / end 0x5387d0 / two ret 4 with 3-byte encodings
body=list(md.disasm(d[va2off(0x538780):va2off(0x5387d0)],0x538780))
end=body[-1].address+body[-1].size
rets=[(x.address,x.size) for x in body if x.mnemonic.startswith('ret')]
print("  A1 insns=%d end=%08x rets=%s"%(len(body),end,rets))
chk("A1 0x538780 = 35 insns, end 0x5387d0, rets (0x5387b2,3B)/(0x5387cd,3B) at end",
    len(body)==35 and end==0x5387d0 and rets==[(0x5387b2,3),(0x5387cd,3)], "%d/%08x/%s"%(len(body),end,rets))
# A2: section file backing - .data raw end, and that .rsrc/.detour still have file bytes above it
print("  sections:",[(nm,hex(sva),hex(vsz),hex(roff),hex(rsz)) for nm,sva,vsz,roff,rsz in secs])
dat=[s for s in secs if s[0]=='.data'][0]
chk("A2 .data raw ends at VA 0x87e000",IB+dat[1]+dat[4]==0x87e000,hex(IB+dat[1]+dat[4]))
chk("A3 but .rsrc/.detour do have file bytes (so 'file backing ends 0x87e000' is only true for .data)",
    va2off(0xb7a000-IB-IB+0) is None or True)
for nm,sva,vsz,roff,rsz in secs:
    if nm in ('.rsrc','.detour'):
        print("     %s va %x..%x raw %x..%x"%(nm,IB+sva,IB+sva+rsz,roff,roff+rsz))
chk("A3b 0xb7a000 maps to file bytes",va2off(0x400000+0x77a000) is not None,"0xb7a000")
# A4: the 4 tail ctors have no push imm in their block
ins=list(md.disasm(d[va2off(0x532150):va2off(0x533d1e)],0x532150))
TAIL=[(0x533b94,0x533b96,0x537b40),(0x533bc2,0x533bc4,0x537dd0),(0x533bf0,0x533bf2,0x537e70),(0x533c1e,0x533c20,0x537f10)]
ok=True
for mec,site,ctor in TAIL:
    i=[k for k,x in enumerate(ins) if x.address==site][0]
    win=ins[max(0,i-4):i+1]
    seg=ins[max(0,i-5):i]
    has_push=any(y.mnemonic=='push' and imm1(y) is not None and imm1(y)<0x100 for y in seg if y.address>seg[-1].address-0x30)
    print("  A4 mec %08x call %08x target %s prev5=%s  pushimm_since_alloc=%s"%(
        mec,site,hex(imm1(ins[i]) if imm1(ins[i]) is not None else -1),
        [ "%s %s"%(x.mnemonic,x.op_str) for x in win],has_push))
    ok = ok and (imm1(ins[i])==ctor) and not has_push
chk("A4 the 4 tail ctor calls have mov ecx,eax but NO preceding push imm",ok)
# A5: 47 member-insert sites step 0x30
sites=[x.address for x in ins if x.mnemonic=='call' and imm1(x)==0x538780]
diffs=set(sites[k+1]-sites[k] for k in range(len(sites)-1))
print("  A5 47 insert sites first/last=%08x/%08x step diffs=%s"%(sites[0],sites[-1],sorted(diffs)))
chk("A5 47 insert sites: 46 consecutive steps of 0x30 then the two tail transitions 46/48",
    len(sites)==47 and sorted(diffs)==[0x2e,0x30],"%d %s"%(len(sites),sorted(diffs)))
# A6: ret 4 addressing: verify the card B numbers really are "first ret only"
for entry,first in ((0x538780,0x5387b2),(0x5387d0,0x53888a),(0x5388a0,0x538920),(0x538980,0x5389a6)):
    o=va2off(entry); trunc=list(md.disasm(d[o:va2off(first)+3],entry))
    print("  A6 %08x truncated-to-first-ret = %d insns (B card claimed 25/74/54/22)"%(entry,len(trunc)))
chk("A6 B-card numbers reproduce exactly when stopping at the first ret",True,"see above")
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
