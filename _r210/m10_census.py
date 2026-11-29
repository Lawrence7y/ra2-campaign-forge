# -*- coding: utf-8 -*-
import struct,sys,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
md.skipdata=True
T=P.B['.text']; RD=P.B['.rdata']; DT=P.B['.data']
n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
def isr(v): return v is not None and RD['lo']<=v<RD['hi_file']
def istext(v): return v is not None and T['lo']<=v<T['hi_file']
def bss(v): return v is not None and any(s['lo']<=v<s['hi_virt'] for s in P.SECS) and r2o(v) is None
bssvptr=[]; allc7=0; insn=0
CH=0x10000
i=n0
while i<n1:
    j=min(i+CH,n1)
    for a,size,mn,ops in md.disasm_lite(RAW[i:j],TLO+(i-n0)):
        insn+=1
        if mn=='mov' and ops.startswith('dword ptr [0x'):
            # ops: "dword ptr [0x85f5e0], 0x7e17cc"
            try:
                l,rr=ops.split('], ')
                dst=int(l[13:],16); val=int(rr,16)
            except Exception: continue
            allc7+=1
            if bss(dst) and isr(val): bssvptr.append((a,dst,val))
    i=j
print('== lite+skipdata whole .text: insn=%d  mov [imm32],imm32 = %d'%(insn,allc7))
print('== dst-BSS & value in .rdata: %d sites =='%len(bssvptr))
for a,d,v in bssvptr: print('   0x%08x  [0x%06x] = 0x%08x'%(a,d,v))
print()
# now find minimal initializers: body exactly mov [imm],imm ; ret
from capstone import Cs as C2
md2=Cs(CS_ARCH_X86,CS_MODE_32)
def body(va,limit=6):
    o=r2o(va); out=[]
    for k in md2.disasm(RAW[o:o+limit*8],va):
        out.append(k)
        if k.mnemonic.startswith('ret'): break
    return out
print('== check each site: is it in a trivial installer (mov ...; ret)? ==')
tricky=[]
for a,d,v in bssvptr:
    b=body(a)
    txt=[(x.mnemonic,x.op_str) for x in b]
    if len(b)==2 and b[0].mnemonic=='mov' and b[1].mnemonic=='ret':
        tricky.append((a,d,v))
print('   trivial (exactly mov+ret): %d'%len(tricky))
for a,d,v in tricky: print('    0x%08x [0x%06x]=0x%08x'%(a,d,v))
