"""R250 m3: the displacement histogram of indirect CALL/JMP in .text.
Q: R237/R241/R249 established that a class object carries vptrs at mdisp offsets
{0,4,8,12}(+rare 1728).  Do real dispatch sites ever go through the NON-zero ones?
Observation that discriminates:
  (a) 'interfaces are dispatched in place' -> call/jmp [reg+4], [reg+8], [reg+12] must
      carry mass comparable to an ordinary field (same share as in a data-access control);
  (b) 'interface vptrs are RTTI/QueryInterface-only' -> dispatch disp histogram is
      dominated by 0 and the 4/8/12 bins are ~0 while a data-access control at the same
      displacements is NOT ~0.
Controls: (C1) same histogram for cmp/test dword ptr [reg+disp] (data reads, not dispatch);
          (C2) total instruction count must match R249's 1150117 (decoder sanity);
          (C3) permute nothing - the statistic is exhaustive (no sampling), so the
          control is scope: restrict to the 4 classes' method bodies and check the same shape.
OOM: disasm_lite only, 64KB blocks, no detail=True, no full-file md.disasm."""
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
RX=re.compile(r'(?:dword ptr )?\[(\w+)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$')
calldisp=collections.Counter(); datadisp=collections.Counter()
nins=0; ncall_ind=0; ncmp_ind=0
CH=0x10000
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        nins+=1
        if mn in ('call','jmp'):
            o=ops
            if o.startswith('dword ptr ['):
                m=RX.match(o)
                if m:
                    ncall_ind+=1
                    calldisp[int(m.group(2),0) if m.group(2) else 0]+=1
        elif mn in ('cmp','test') and 'dword ptr [' in ops:
            o=ops.split(', ')[0]
            m=RX.match(o)
            if m:
                ncmp_ind+=1
                datadisp[int(m.group(2),0) if m.group(2) else 0]+=1
        elif mn=='mov' and 'dword ptr [' in ops:
            pass
print('instr %d ; indirect call/jmp %d ; cmp/test mem %d'%(nins,ncall_ind,ncmp_ind))
def rep(name,c,total):
    print('%s total=%d distinct=%d'%(name,total,len(c)))
    print('  top12:',[(hex(k),v) for k,v in c.most_common(12)])
    for k in (0,4,8,12,16,20,24,28,32,36):
        print('    disp %-4d %6d  %5.3f%%'%(k,c.get(k,0),100.0*c.get(k,0)/max(1,total)))
rep('CALLDISP',calldisp,ncall_ind)
rep('DATADISP',datadisp,ncmp_ind)
# cross-check: are the top non-zero call disps present in the global BCA mdisp set?
allmd=collections.Counter()
for td in P:
    for r in P[td]['recs']: allmd[r['mdisp'] or 0]+=1
print('\nglobal BCA mdisp distinct %d ; census top12 %s'%(len(allmd),[(hex(k),v) for k,v in allmd.most_common(12)]))
top=[k for k,v in calldisp.most_common(40) if k not in (0,)]
print('top nonzero call disps:',[hex(k) for k in top[:20]])
print('   of which are a BCA mdisp of >=1 class:',sum(1 for k in top if k in allmd),'/',len(top))
print('   of which are in {4,8,12}:',[k for k in top if k in (4,8,12)])
json.dump(dict(m1=dict(calldisp={hex(k):v for k,v in calldisp.items()},datadisp={hex(k):v for k,v in datadisp.items()},
                nins=nins,ncall=ncall_ind,ncmp=ncmp_ind)),open('calldisp.json','w'))
print('wrote calldisp.json')
