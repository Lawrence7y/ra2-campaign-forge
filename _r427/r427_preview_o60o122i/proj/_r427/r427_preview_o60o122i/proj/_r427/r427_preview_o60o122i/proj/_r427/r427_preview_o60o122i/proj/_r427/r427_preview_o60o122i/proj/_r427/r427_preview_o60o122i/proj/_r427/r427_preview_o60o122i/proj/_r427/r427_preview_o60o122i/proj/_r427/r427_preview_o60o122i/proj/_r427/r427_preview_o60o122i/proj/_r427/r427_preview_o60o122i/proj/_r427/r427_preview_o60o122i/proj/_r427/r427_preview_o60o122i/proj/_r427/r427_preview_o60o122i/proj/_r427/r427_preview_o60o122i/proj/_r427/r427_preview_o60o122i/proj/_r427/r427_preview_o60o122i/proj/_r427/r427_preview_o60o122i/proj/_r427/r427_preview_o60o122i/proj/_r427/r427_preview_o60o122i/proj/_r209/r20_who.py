# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
# build linear decode map once (resync), to find function boundaries: nearest preceding ret/padding
ins={}
cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); ins[a]=(sz,mn,op)
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
ks=sorted(ins)
import bisect
def encl(addr):
    i=bisect.bisect_right(ks,addr)-1
    # walk back to previous ret, or start after nop-padding
    j=i
    while j>0:
        sz,mn,op=ins[ks[j]]
        if mn.startswith('ret') or mn=='int3' or (mn=='add' and ks[j]>addr):
            break
        j-=1
    # also walk back over nops
    while j>0 and ins[ks[j]][1]=='nop': j-=1
    return ks[j+1] if ins[ks[j]][1].startswith('ret') else ks[j]
DW=[0x5c2dc7,0x5c2e83,0x5c2ecc,0x5d6977,0x5d69ca,0x5d6a0e,0x5d6b4c,0x5d6c2f,0x5ee761,0x5ee8a0,0x5ee8ca,0x5ee9a7]
BW=[0x4a8759,0x4a9485,0x4aba5e,0x4aba9d,0x4abaa4]
print('== dword writers encloser ==')
for a in DW:
    e=encl(a); print('   0x%x in func~0x%x delta=0x%x'%(a,e,a-e))
print('== byte writers encloser ==')
for a in BW:
    e=encl(a); print('   0x%x in func~0x%x delta=0x%x'%(a,e,a-e))
# read all lines near writers for arg pattern
for lo,n,lab in ((0x5c2e60,0x80,'0x5c2e83 grp'),(0x5d69b0,0x80,'0x5d69ca grp'),(0x5ee880,0x60,'0x5ee8a0 grp'),(0x4a8720,0x60,'0x4a8759 byte')):
    print('== %s =='%lab)
    o=P.r2o(lo)
    for i in md.disasm(P.RAW[o:o+n],lo): print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
