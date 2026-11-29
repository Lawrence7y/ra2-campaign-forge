# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']
n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
i=n0; rawsites=[]
while i<n1-11:
    if RAW[i]==0xc7 and RAW[i+1]==0x05 and RAW[i+10]==0xc3:
        rawsites.append(TLO+(i-n0)); i+=11
    else: i+=1
print('raw pattern c7 05 ... c3 sites =',len(rawsites))
# validity: is each a real instruction start under block-level disasm?
CH=0x10000; starts=set()
i=n0
while i<n1:
    j=min(i+CH,n1)
    for a,size,mn,ops in md.disasm_lite(RAW[i:j],TLO+(i-n0)): starts.add(a)
    i=j
valid=[a for a in rawsites if a in starts]
print('of which are real instruction starts (lite, skipdata=False, 64KB blocks) =',len(valid))
md.skipdata=True
starts2=set()
i=n0
while i<n1:
    j=min(i+CH,n1)
    for a,size,mn,ops in md.disasm_lite(RAW[i:j],TLO+(i-n0)): starts2.add(a)
    i=j
valid2=[a for a in rawsites if a in starts2]
print('of which are real instruction starts (lite, skipdata=True, 64KB blocks) =',len(valid2))
print('invalid(raw-only) =',[hex(a) for a in rawsites if a not in starts2][:10])
print('5 rdata-value sites all valid2:', all(a in starts2 for a in (0x429200,0x4e7ce0,0x4e7de0,0x753a3a,0x753aba)))
