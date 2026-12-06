# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for a,ttl in ((0x529560,'0x529560'),(0x5295f0,'0x5295f0 head')):
    print('='*8,ttl)
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+0x60],a))
    for i in ins[:22]:
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('  %04x %-22s %-40s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
# find call dword ptr [reg+0x64]/[+0x68] sites
T0=P.B['.text']['lo'];T1=P.B['.text']['hi_file']
pat64=re.compile(rb'\xff[\x50-\x57]\x64')   # call [reg+0x64]
pat68=re.compile(rb'\xff[\x50-\x57]\x68')
blob=P.RAW[P.r2o(T0):P.r2o(T1)]
for name,pat in (('[reg+0x64]',pat64),('[reg+0x68]',pat68)):
    hits=[T0+m.start() for m in pat.finditer(blob)]
    print('%s call sites=%d %s'%(name,len(hits),[hex(h) for h in hits[:20]]))
