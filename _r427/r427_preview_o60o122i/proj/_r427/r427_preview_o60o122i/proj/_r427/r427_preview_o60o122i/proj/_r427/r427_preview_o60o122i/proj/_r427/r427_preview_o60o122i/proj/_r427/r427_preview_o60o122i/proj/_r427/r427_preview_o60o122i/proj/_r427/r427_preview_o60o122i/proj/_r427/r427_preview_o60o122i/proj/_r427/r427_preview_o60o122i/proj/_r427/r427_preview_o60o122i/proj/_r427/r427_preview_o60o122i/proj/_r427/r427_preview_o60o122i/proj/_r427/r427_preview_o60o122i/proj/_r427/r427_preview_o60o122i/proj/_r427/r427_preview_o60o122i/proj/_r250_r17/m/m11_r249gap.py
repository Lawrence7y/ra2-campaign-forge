"""R250 m11: what exactly are R249's 4564 'vfptr store' sites?
Our sweep finds 4709 instructions with a vtable VA as the immediate.  145 of them R249 did
NOT record.  Question: are those 145 real stores that R249's regex missed, or does R249's
4564 itself contain non-stores (mov reg, IMM = address loads, not installs)?
This decides whether R249's headline '4564 store sites / 1008 vtables' describes stores or
merely mentions, and therefore how the all-or-nothing law must be re-captioned.
Control: the same classification applied to the 4564 common addresses."""
import sys, collections, json, re
R250='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0,R250+'/_r244_r17/m')
from m1_common import *
import lib, pefile, capstone
EXE=R250+'/ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
SEC=[(s.Name.rstrip(b'\0').decode(),0x400000+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(EXE,'rb').read()
_,tva,tvs,tpr,tsr=[x for x in SEC if x[0]=='.text'][0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
claim=collections.defaultdict(set)
for c,vs in VTS.items():
    for v in vs: claim[v].add(COLS[c]['mdisp'])
VT=set(claim)
REG=('eax','ebx','ecx','edx','esi','edi','ebp','esp')
RXM=re.compile(r'(?:byte |word |dword )?ptr \[')
CH=0x10000; seen={}
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        if ', 0x' not in ops: continue
        try: imm=int(ops.rsplit(', ',1)[1],16)
        except ValueError: continue
        if imm not in VT: continue
        lhs=ops.rsplit(', ',1)[0]
        if RXM.search(lhs): kind='store-mem'
        elif lhs in REG: kind='load-imm'
        else: kind='other'
        seen[a]=(imm,mn,lhs,kind)
j=json.load(open(R250+'/_r249_r17/m/vtstores3.json'))
r249=set()
for k,v in j['stores'].items():
    for a in v: r249.add(a)
both=r249 & set(seen)
print('our instrs %d ; R249 addr %d ; common %d ; R249-only %d ; ours-only %d'
      %(len(seen),len(r249),len(both),len(r249-set(seen)),len(set(seen)-r249)))
def cls(addrs,label):
    c=collections.Counter(seen[a][3] for a in addrs)
    print('%-12s %s'%(label,dict(c)))
    return c
c_all=cls(set(seen),'ALL-ours')
c_r249=cls(r249,'R249-set')
c_only=cls(set(seen)-r249,'OURS-ONLY')
print('\n=> R249 sites that are actually address LOADS (mov reg, IMM), not stores: %d'
      %c_r249.get('load-imm',0))
print('=> our 145 extra: %s'%dict(c_only))
print('\nexamples of R249 load-imm:',[ (hex(a),seen[a][1],seen[a][2]) for a in list(r249)[:0]])
li=[a for a in both if seen[a][3]=='load-imm'][:6]
print('   ',[(hex(a),seen[a][1],seen[a][2]) for a in li])
st=[a for a in both if seen[a][3]=='store-mem']
print('\nREAL mem stores in R249 set: %d ; distinct vtables %d'
      %(len(st),len({seen[a][0] for a in st})))
print('REAL mem stores overall: %d ; distinct vtables %d'
      %(sum(1 for a in seen if seen[a][3]=='store-mem'),
        len({seen[a][0] for a in seen if seen[a][3]=='store-mem'})))
# so how does R249's 1008 compare with stores+loads union?
print('union of vtable VAs over ALL 4709: %d'%len({seen[a][0] for a in seen}))
print('union over R249 4564: %d'%len({seen[a][0] for a in r249}))
print('\nwhy the 2-vtable gap: vtables present only in our 145 extras:')
ev={seen[a][0] for a in set(seen)-r249}
print('   ',[hex(x) for x in ev])
json.dump(dict(kind={hex(a):seen[a][3] for a in seen}),open('r249gap.json','w'))
print('wrote r249gap.json')
