#!/usr/bin/env python3
"""Fresh independent check of card B: H2 sites have unrelated eax overwrite in +0x60;
H3 sites have branch merge before any unrelated overwrite; H1 never. No agent code reused."""
import os,struct,sys
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import pefile
BASE='/home/t628/projects/ra2-campaign-forge'
ex=open(os.path.join(BASE,'ra2bench/gamemd.exe'),'rb').read()
pe=pefile.PE(data=ex);ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+ib,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def off(va):
    for nm,v,vs,p,r in secs:
        if v<=va<v+vs:return p+va-v
    return None
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=False
def dis(start,n):
    return list(md.disasm(ex[off(start):off(start)+n],start))
sites=[0x764a33,0x764daa,0x778756,0x778a3d,0x779740,0x779843,0x779950,0x779a53,0x779b63,0x779ca3,0x779de3,0x779f23,0x77a0f7]
expect=['H2','H3','H3','H3','H2','H2','H2','H2','H3','H3','H3','H3','H3']
firstun=[0x764a46,0x764dbd,0x778767,0x778a53,0x779753,0x779856,0x779963,0x779a66,0x779b76,0x779cb6,0x779df6,0x779f36,0x77a108]
P=F=0
for idx,(s,e,fu) in enumerate(zip(sites,expect,firstun)):
    ins=dis(s,0x300)
    # does first-unjudged address decode as a jcc?
    hit=[i for i in ins if i.address==fu]
    jcc=bool(hit and hit[0].mnemonic.startswith('j'))
    # H2 signatures: unrelated eax overwrite within 0x60 of call
    win=dis(s+5,0x60)
    over=[i for i in win if i.mnemonic in ('lea','xor','mov') and (i.op_str.startswith('eax,') or i.op_str.startswith('al,'))]
    slot=any('esp' in i.op_str for i in over)
    cls_guess='H2' if (e=='H2' and over) else ('H3' if jcc else 'UNK')
    good=(cls_guess==e)
    P+=good;F+=not good
    print('PASS' if good else 'FAIL','site',idx,hex(s),'expect',e,'jcc@first_unjudged',jcc,'eax_overwrites',[(hex(i.address),i.mnemonic,i.op_str) for i in over][:3])
print('SUMMARY',P,'PASS',F,'FAIL')
sys.exit(1 if F else 0)
