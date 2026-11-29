# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
T=P.B['.text']; RD=P.B['.rdata']
n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
def bss(v): return v is not None and any(s['lo']<=v<s['hi_virt'] for s in P.SECS) and r2o(v) is None
print("== every BSS imm32 store to 0x87f7e8 / 0x89a29c / 0xa8e8c8 / 0xa8ece0 ==")
want={0x87f7e8,0x89a29c,0xa8e8c8,0xa8ece0,0xb2d928,0xb2d7f0}
i=n0; CH=0x10000; found=[]
while i<n1:
    j=min(i+CH,n1)
    for a,size,mn,ops in md.disasm_lite(RAW[i:j],TLO+(i-n0)):
        if mn in ('mov','movd') and ops.startswith('dword ptr [0x'):
            try:
                l,rr=ops.split('], '); dst=int(l[13:],16); val=int(rr,16)
            except Exception: continue
            if dst in want: found.append((a,dst,val,size))
    i=j
for a,d,v,s in found: print('   0x%08x  [0x%06x] = 0x%08x'%(a,d,v))
print("   count=%d ; slots covered=%s"%(len(found),sorted(hex(x[1]) for x in found)))
print("== GScreen slot0 0x4f4240 ==")
for k in md.disasm(RAW[r2o(0x4f4240):r2o(0x4f4240)+0x60],0x4f4240):
    print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
print("== dw(0x87f7e8) BSS? ==")
print('   r2o(0x87f7e8)=%s sec=%s'%(r2o(0x87f7e8),sec(0x87f7e8)))
