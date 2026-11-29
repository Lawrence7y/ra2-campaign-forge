# -*- coding: utf-8 -*-
"""R211 侦察：表二 4 函数体 + 0x7cbdaf/0x7cbed3 体 + 0x7b86b0 + 0x89a29c 站点"""
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw; T=P.B['.text']
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
def body(va,n=60):
    o=r2o(va); out=[]
    for i in md.disasm(RAW[o:o+600],va):
        out.append('%08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
        if len(out)>=n: break
    return out
for va,name in [(0x7c979c,'T2[1]'),(0x7cb33d,'T2[2]'),(0x7d386a,'T2[3]'),(0x7d9fac,'T2[4]'),
                (0x7cbdaf,'initterm_host'),(0x7cbed3,'_initterm'),(0x7b86b0,'?7b86b0'),(0x7c978a,'_onexit_wrap')]:
    print('==== %s @%08x  sec=%s'%(name,va,P.sec_of(va)))
    for l in body(va,40): print('   ',l)
# 0x89a29c 立即数站点
tgt=struct.pack('<I',0x89a29c); i=RAW.find(tgt); st=[]
while i>=0:
    va=None
    for s in P.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr'])
    st.append(va); i=RAW.find(tgt,i+1)
print('==== 0x89a29c dword sites:',len(st),[hex(x) for x in st][:20])
