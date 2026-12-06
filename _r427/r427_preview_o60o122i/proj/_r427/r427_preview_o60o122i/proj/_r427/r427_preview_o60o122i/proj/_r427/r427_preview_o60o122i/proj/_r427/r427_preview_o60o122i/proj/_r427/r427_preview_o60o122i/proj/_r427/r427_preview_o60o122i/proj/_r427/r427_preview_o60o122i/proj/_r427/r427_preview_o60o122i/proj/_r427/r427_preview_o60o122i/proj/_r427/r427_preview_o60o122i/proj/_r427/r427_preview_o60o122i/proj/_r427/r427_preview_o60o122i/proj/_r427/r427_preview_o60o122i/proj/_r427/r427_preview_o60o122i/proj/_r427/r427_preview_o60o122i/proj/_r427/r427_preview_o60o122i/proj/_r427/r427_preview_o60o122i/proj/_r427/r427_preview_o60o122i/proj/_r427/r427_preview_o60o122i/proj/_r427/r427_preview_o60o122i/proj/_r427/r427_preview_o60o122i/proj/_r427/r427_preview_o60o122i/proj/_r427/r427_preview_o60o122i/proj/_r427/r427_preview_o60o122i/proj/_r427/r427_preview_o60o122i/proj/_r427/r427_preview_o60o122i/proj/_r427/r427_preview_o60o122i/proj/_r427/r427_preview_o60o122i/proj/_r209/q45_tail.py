import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
lo,hi=0x6a49e0,0x6a4a10
o=P.r2o(lo)
for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
    print('%08x %-18s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('--- 0x6a4930 static call sites + [esi+0x98]/+0x9c/+0xa5 writers ===')
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; T=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
LIN={}; cur=0
while cur<len(T):
    n=min(0x10000,len(T)-cur); cons=0
    for a,sz,mn,op in md.disasm_lite(T[cur:cur+n],TLO+cur):
        cons=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
    if cons<n: cur+=cons+1 if cons>0 else 1
    else: cur+=n
KS=sorted(LIN)
print('call 0x6a4930:',[hex(a) for a in KS if LIN[a][1] in ('call','jmp') and LIN[a][2]=='0x6a4930'])
print('call 0x6a48a0:',[hex(a) for a in KS if LIN[a][1] in ('call','jmp') and LIN[a][2]=='0x6a48a0'])
print('0x7e4db8 imm hits:',[hex(KS[i]) for i in range(len(KS)) if '0x7e4db8' in LIN[KS[i]][2]][:6])
