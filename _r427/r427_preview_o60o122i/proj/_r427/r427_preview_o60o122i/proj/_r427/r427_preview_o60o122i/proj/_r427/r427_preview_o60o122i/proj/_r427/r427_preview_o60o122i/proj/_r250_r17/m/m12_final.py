"""R250 m12: definitive cross-tab of the 4564 vfptr install STORES, and the final
code-side statement about the RTTI interface positions.
Cross-tab axes: (a) addressing form of the destination; (b) base register class.
Then the headline claim: among installs into an OBJECT register with a displacement,
is the displacement the RTTI position (COL mdisp) of some class claiming that vtable?
Controls: C1 shuffled COL mdisp ; C2 D+4 / D-4 shift ; C3 instruction total 1150117."""
import sys, collections, json, random, re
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
REG=('eax','ebx','ecx','edx','esi','edi','ebp','esp'); OBJ=('esi','edi','eax','ebx','ecx','edx'); STK=('esp','ebp')
RX1=re.compile(r'^(?:byte |word |dword )?ptr \[(\w+)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$')
RXABS=re.compile(r'^(?:byte |word |dword )?ptr \[(0x[0-9a-f]+)\]$')
CH=0x10000; stores=[]; loads=0; nins=0
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        nins+=1
        if ', 0x' not in ops: continue
        try: imm=int(ops.rsplit(', ',1)[1],16)
        except ValueError: continue
        if imm not in VT: continue
        lhs=ops.rsplit(', ',1)[0]
        if '[' not in lhs: loads+=1; continue
        m=RX1.match(lhs)
        if m and m.group(1) in REG:
            d=int(m.group(3),0) if m.group(3) else 0
            if m.group(2)=='-': d=-d
            stores.append((a,imm,('reg',m.group(1),d)))
        elif RXABS.match(lhs): stores.append((a,imm,('abs',)))
        else: stores.append((a,imm,('idx/other',lhs[:32])))
print('instr %d ; vtable-VA mem STORES %d ; pure address LOADS (mov reg,imm) %d'
      %(nins,len(stores),loads))
F=collections.Counter(s[2][0] for s in stores)
print('store form:',dict(F))
print('  CHECK 4272-ish single-reg single-disp + indexed == total:',
      sum(1 for s in stores if s[2][0]=='reg'),'+',F['idx/other'],'+',F['abs'],
      '=',len(stores))
single=[s for s in stores if s[2][0]=='reg']
obj=[s for s in single if s[2][1] in OBJ]; stk=[s for s in single if s[2][1] in STK]
print('\nsingle-reg single-disp stores %d ; object-reg %d ; stack-reg %d'%(len(single),len(obj),len(stk)))
def hit(sub,cd):
    return sum(1 for s in sub if s[2][2] in cd[s[1]])
for lbl,sub in (('OBJECT-REG',obj),('STACK-REG',stk)):
    h=hit(sub,claim)
    hs=hit(sub,{k:{v+s for v in ()} or v for k,v in claim.items()})
    print('  %-11s D in claim(V): %4d / %4d = %.2f%%'%(lbl,h,len(sub),100.0*h/len(sub)))
# displacement-conditioned: exclude D=0
nz=[s for s in obj if s[2][2]!=0]
h=hit(nz,claim)
print('  OBJECT-REG with NONZERO D: %d ; D in claim(V): %d = %.2f%%'%(len(nz),h,100.0*h/max(1,len(nz))))
print('     their D histogram:',[(hex(k),v) for k,v in collections.Counter(s[2][2] for s in nz).most_common(10)])
# C1 shuffle
rnd=random.Random(250); cpos=sorted(VTS.keys()); mds=[COLS[c]['mdisp'] for c in cpos]; rnd.shuffle(mds)
fc=collections.defaultdict(set)
for c,mm in zip(cpos,mds):
    for v in VTS[c]: fc[v].add(mm)
h=hit(nz,fc); print('  C1 shuffled COL mdisp: %d / %d = %.2f%%'%(h,len(nz),100.0*h/len(nz)))
for sh in (4,-4):
    h=sum(1 for s in nz if (s[2][2]+sh) in claim[s[1]])
    print('  C2 D%+d: %d / %d = %.2f%%'%(sh,h,len(nz),100.0*h/len(nz)))
# D=0 sites: is 0 always in claim? (primary vptr)
z=[s for s in obj if s[2][2]==0]
hz=hit(z,claim)
print('  OBJECT-REG D==0: %d ; 0 in claim(V): %d = %.2f%%'%(len(z),hz,100.0*hz/len(z)))
# the interface positions specifically
for d in (4,8,12,16,20,24):
    sub=[s for s in obj if s[2][2]==d]
    if not sub: print('  D=%d: 0 installs'%d); continue
    print('  D=%-3d installs %4d ; in claim %4d = %.1f%% ; of those, claim-set is the %d-offset: %d'
          %(d,len(sub),hit(sub,claim),100.0*hit(sub,claim)/len(sub),d,
            sum(1 for s in sub if s[2][2] in claim[s[1]])))
json.dump(dict(nins=nins,stores=len(stores),loads=loads,form=dict(F),
   single=len(single),obj=len(obj),stk=len(stk),nonzero=len(nz),
   nz_hit=hit(nz,claim),z=len(z),z_hit=hz),open('final.json','w'))
print('wrote final.json')
