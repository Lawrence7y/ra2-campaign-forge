import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
lo,hi=0x511850,0x512165
o=P.r2o(lo); raw=P.RAW[o:o+(hi-lo)]
ins=[]; i=0
while i<len(raw):
    b=list(md.disasm(raw[i:i+16],lo+i,count=1))
    if not b: i+=1; continue
    ins.append(b[0]); i+=b[0].size
d=0; D={}
for x in ins:
    D[x.address]=d
    mn,op=x.mnemonic,x.op_str
    if mn=='push': d-=4
    elif mn=='pop': d+=4
    elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
    elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
print('d at key addrs:')
for a in (0x511d42,0x511d83,0x511da4,0x511de5,0x511df2,0x511e02,0x511f38,0x51206e,0x511909,0x5118fb):
    print('  %08x d=%d'%(a,D.get(a,0)))
print('accesses eff in [0x330,0x380]:')
for x in ins:
    m=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]',x.op_str)
    if not m: continue
    dd=D[x.address]; off=int(m.group(1),16); eff=off-dd
    if 0x330<=eff<=0x380:
        print('  %08x d=%5d off=0x%02x eff=0x%03x  %-6s %s'%(x.address,dd,off,eff,x.mnemonic,x.op_str))
