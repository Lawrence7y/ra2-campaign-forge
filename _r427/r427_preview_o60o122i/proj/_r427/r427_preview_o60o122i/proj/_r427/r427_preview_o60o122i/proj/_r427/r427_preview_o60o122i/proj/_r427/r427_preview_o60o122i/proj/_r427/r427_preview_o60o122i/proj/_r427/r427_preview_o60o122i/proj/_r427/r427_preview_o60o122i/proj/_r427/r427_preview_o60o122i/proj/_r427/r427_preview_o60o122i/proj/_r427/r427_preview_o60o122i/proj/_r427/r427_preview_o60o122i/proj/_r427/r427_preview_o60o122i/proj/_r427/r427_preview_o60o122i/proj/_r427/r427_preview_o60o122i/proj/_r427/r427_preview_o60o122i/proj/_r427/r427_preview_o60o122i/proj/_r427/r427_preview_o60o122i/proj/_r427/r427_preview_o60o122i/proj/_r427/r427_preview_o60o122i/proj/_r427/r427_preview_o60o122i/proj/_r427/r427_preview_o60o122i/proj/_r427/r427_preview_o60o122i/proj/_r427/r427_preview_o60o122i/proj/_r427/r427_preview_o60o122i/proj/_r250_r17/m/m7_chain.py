"""R250 m7: two-level dispatch chains -- the real signature of interface dispatch.
Signature:  mov reg,[obj+D] ... call dword ptr [reg+K]      (D = vptr position, K = slot)
Q: does the first-hop displacement D of real dispatch chains concentrate on the RTTI
   interface positions {4,8,12} (and 0 for primary), or does the mass sit on plain struct
   fields (0x84,0x48,0x2c ...), i.e. member function pointers unrelated to RTTI?
Discriminating: compare first-hop D mass against the SAME D histogram for chains of the
   form  mov reg,[anything+D]; call [reg+K]  where the base is *not* provably an object
   (i.e. all chains, unqualified) -- if object chains look like all chains, RTTI adds
   nothing.  Also compare against total memory-operand displacement baseline (m5 T2).
Controls: P6 replace K by K+0x4000 -> engine is exhaustive so this is only a decoder sanity
   (all sites still found, just re-binned); P7 make the chain tracker depth-0 (never
   propagate) -> chain count must collapse to m2's 2746 single-hop figure.
OOM: disasm_lite 64KB blocks, no detail."""
import sys, collections, json, re
R='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0,R+'/_r244_r17/m')
from m1_common import *
import lib, pefile, capstone
EXE=R+'/ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
SEC=[(s.Name.rstrip(b'\0').decode(),0x400000+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(EXE,'rb').read()
_,tva,tvs,tpr,tsr=[x for x in SEC if x[0]=='.text'][0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
REG=('eax','ebx','ecx','edx','esi','edi','ebp','esp')
RXM=re.compile(r'^(?:dword ptr )?\[(\w+)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$')
def memop(o):
    m=RXM.match(o)
    if not m or m.group(1) not in REG: return None
    return m.group(1), int(m.group(2),0) if m.group(2) else 0
CH=0x10000; chains=[]; nins=0
WRITE_MNEM={'mov','movzx','movsx','lea','add','sub','xor','and','or','pop','inc','dec','imul','shl','shr','neg','not','xchg','movsx'}
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    env={}   # reg -> tuple of disp hops from an assumed object root
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        nins+=1
        osp=ops.split(', ')
        if mn=='mov' and len(osp)==2 and osp[0] in REG:
            mo=memop(osp[1])
            if mo: env[osp[0]]=env.get(mo[0],())+(mo[1],)
            else: env.pop(osp[0],None)
        elif mn in ('call','jmp'):
            mo=memop(osp[0])
            if mo and mo[0] in env:
                ch=env[mo[0]]
                if len(ch)>=1: chains.append((a,mn,ch,mo[1]))
            if mn=='call':
                for r in ('eax','ecx','edx'): env.pop(r,None)
        elif mn in ('call','jmp'):
            pass
        elif mn in WRITE_MNEM and osp and osp[0] in REG:
            env.pop(osp[0],None)
        if mn in ('ret','retn','int3'): env={}
print('instr %d ; dispatch chains %d'%(nins,len(chains)))
def hop(ch,i):
    return ch[i] if len(ch)>i else None
L1=collections.Counter(ch[0] for a,m,ch,k in chains)
L2=collections.Counter(ch[1] for a,m,ch,k in chains if len(ch)>1)
print('chain depth histogram:',collections.Counter(len(ch) for a,m,ch,k in chains))
print('\nFIRST-HOP D (vptr position) top14:',[(hex(k),v) for k,v in L1.most_common(14)])
tot=len(chains)
for d in (0,4,8,12,16,0x2c,0x48,0x84,0xb0):
    print('   D=%-6s %5d  %5.2f%%'%(hex(d),L1.get(d,0),100.0*L1.get(d,0)/tot))
rtti=sum(L1.get(d,0) for d in (0,4,8,12,16,20,24))
print('   mass at {0,4,8,12,16,20,24}: %d = %.2f%%'%(rtti,100.0*rtti/tot))
print('\nSECOND-HOP disp (field inside the interface/vptr target) top10:',[(hex(k),v) for k,v in L2.most_common(10)])
# baseline: all memory operands' displacement, and 2nd hop restricted
json.dump(dict(nins=nins,chains=[[a,m,list(ch),k] for a,m,ch,k in chains],
  L1={hex(k):v for k,v in L1.items()}, L2={hex(k):v for k,v in L2.items()}),
  open('chains.json','w'))
print('wrote chains.json')
