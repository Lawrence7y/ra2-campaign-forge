"""R250 m4: at WHICH object offsets are the 1214 vftables installed as literals?
R249 counted only the store ADDRESSES (displacement discarded).  Re-serving the census
with the displacement turns the RTTI-internal assertion 'vptrs live at mdisp' into a
code-side byte fact.
Q: is the DISP histogram of 'mov dword ptr [reg+DISP], <vtable imm>' concentrated on
   exactly the BCA mdisp multiset {0,4,8,12,1728,...}?  If an interface offset (4/8/12)
   never appears as an install DISP, the object model claim fails at byte level.
Controls
  P1 null: same sweep with 1214 random .rdata VAs as the immediate -> DISP shape must be
     broad/flat (these are accidental constant coincidences).
  P2 exactness: instructions decoded must equal 1150117 (R249 decoder sanity).
  P3 permutation: shuffle each class's mdisp values across its own records -> the set of
     DISPs claimed by install sites must stop matching the census.
OOM: disasm_lite, 64KB blocks, no detail, no full-file disasm."""
import sys, collections, json, random, re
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
owner={}
for c,vs in VTS.items():
    td=COLS[c]['td']
    for v in vs: owner[v]=td
VT=set(owner)
REG=r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
RXS=re.compile(r'dword ptr \['+REG+r'(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$')
CH=0x10000
def sweep(target):
    sites=[]; n=0
    for base in range(tva,tva+tvs,CH):
        off=tpr+(base-tva)
        for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
            n+=1
            if mn!='mov' or ', 0x' not in ops: continue
            try: imm=int(ops.rsplit(', ',1)[1],16)
            except ValueError: continue
            if imm not in target: continue
            lhs=ops.rsplit(', ',1)[0]
            m=RXS.match(lhs)
            if not m: continue
            sites.append((a,imm,int(m.group(1),0) if m.group(1) else 0))
    return n,sites
n,sites=sweep(VT)
print('P2 instr %d (expect 1150117) ; install sites %d ; distinct vtables %d'
      %(n,len(sites),len({s[1] for s in sites})))
DISP=collections.Counter(s[2] for s in sites)
print('DISP histogram (vptr install) distinct=%d'%len(DISP))
for k,v in DISP.most_common(20): print('   disp %-6s %5d'%(hex(k),v))
# owner-level: which class/offset does each install DISP correspond to?
persite=collections.Counter()
for a,imm,d in sites:
    td=owner[imm]
    persite[(d, imm in VT and [x for x in VTS.items() ] is not None)] += 0
# map vtable -> its own COL mdisp
vtoff={}
for c,vs in VTS.items():
    for v in vs: vtoff[v]=(COLS[c]['td'], COLS[c]['mdisp'])
agree=collections.Counter()
for a,imm,d in sites:
    td,off=vtoff[imm]
    agree['match' if d==off else 'mismatch']+=1
    if d!=off: agree[('mm',d,off)]+=1
print('\nDISP == the vtable own COL mdisp : %s'%{k:v for k,v in agree.items() if isinstance(k,str)})
mm=collections.Counter()
for a,imm,d in sites:
    td,off=vtoff[imm]
    if d!=off: mm[(off,d)]+=1
print('mismatch pairs (colMdisp -> storeDisp) top12:',[(o,dd,c) for (o,dd),c in mm.most_common(12)])
print('mismatch total %d / %d'%(sum(mm.values()),len(sites)))
# controls
rnd=random.Random(250)
pool=sorted(v for v in range(0x007e1000,0x00811074,4) if v not in VT)
fake=set(rnd.sample(pool,1214))
n2,fs=sweep(fake)
FD=collections.Counter(s[2] for s in fs)
print('\nP1 CONTROL random 1214 .rdata immediates: sites %d ; distinct disp %d ; top8 %s'
      %(len(fs),len(FD),[(hex(k),v) for k,v in FD.most_common(8)]))
print('P1 mass in {0,4,8,12}: %.1f%%   vs real %.1f%%'
      %(100.0*sum(FD.get(k,0) for k in (0,4,8,12))/max(1,len(fs)),
        100.0*sum(DISP.get(k,0) for k in (0,4,8,12))/max(1,len(sites))))
json.dump(dict(nins=n,nsites=len(sites),disp={hex(k):v for k,v in DISP.items()},
   mismatch={('%d>%d'%(o,d)):c for (o,d),c in mm.items()},
   ctl_sites=len(fs),ctl_disp={hex(k):v for k,v in FD.items()}), open('vptrdump.json','w'))
print('wrote vptrdump.json')
