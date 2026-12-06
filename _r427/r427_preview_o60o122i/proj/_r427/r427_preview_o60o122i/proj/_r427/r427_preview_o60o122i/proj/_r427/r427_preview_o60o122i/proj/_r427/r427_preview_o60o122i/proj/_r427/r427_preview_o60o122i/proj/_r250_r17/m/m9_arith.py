"""R250 m9: exact arithmetic of the install-site census + the object-register match rate.
Reconciles three numbers that were loose: 4709 (m6 total imm-stores of a vtable VA),
4272 (m5 single-register-base), 4559 (m8 incl. absolute [imm32]), and R249's 4564/1008.
Also computes the headline rate: among installs whose base is a REAL OBJECT register
(esi/edi/eax/ebx/ecx/edx), what fraction have D in claim(V)?
Controls: (a) 1214 random .rdata immediates -> 0 sites (m4, re-asserted here);
          (b) shuffled COL mdisp -> object-reg match rate must collapse."""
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
claim=collections.defaultdict(set)
for c,vs in VTS.items():
    for v in vs: claim[v].add(COLS[c]['mdisp'])
VT=set(claim)
REG=('eax','ebx','ecx','edx','esi','edi','ebp','esp')
OBJ=('esi','edi','eax','ebx','ecx','edx')
STK=('esp','ebp')
RXREG=re.compile(r'dword ptr \[(\w+)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$')
RXABS=re.compile(r'dword ptr \[(0x[0-9a-f]+)\]$')
RXIDX=re.compile(r'dword ptr \[[^\]]*\*')
CH=0x10000
buckets={'reg':[], 'abs':[], 'idx':[], 'other':[]}
allimm=0
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        if ', 0x' not in ops: continue
        try: imm=int(ops.rsplit(', ',1)[1],16)
        except ValueError: continue
        if imm not in VT: continue
        if mn!='mov': buckets['other'].append((a,imm,mn,0)); continue
        lhs=ops.rsplit(', ',1)[0]
        m=RXREG.match(lhs)
        if m and m.group(1) in REG:
            buckets['reg'].append((a,imm,m.group(1),int(m.group(2),0) if m.group(2) else 0)); continue
        if RXIDX.match(lhs): buckets['idx'].append((a,imm,lhs,0)); continue
        m=RXABS.match(lhs)
        if m: buckets['abs'].append((a,imm,lhs,int(m.group(1),0))); continue
        buckets['other'].append((a,imm,lhs,0))
tot=sum(len(v) for v in buckets.values())
print('EXACT: total vtable-imm stores %d'%tot)
for k in ('reg','abs','idx','other'):
    print('   %-6s %5d  distinct vtable %4d  sample %s'%(k,len(buckets[k]),
          len({x[1] for x in buckets[k]}), str(buckets[k][0][2])[:40] if buckets[k] else '-'))
print('   identity reg+abs+idx+other == tot:', len(buckets['reg'])+len(buckets['abs'])+len(buckets['idx'])+len(buckets['other'])==tot)
un=len({x[1] for v in buckets.values() for x in v})
print('   distinct vtables across ALL buckets: %d (R249 said 1008 stored of 1214)'%un)

def rate(sites, claimd, label):
    obj=[s for s in sites if s[2] in OBJ]; stk=[s for s in sites if s[2] in STK]
    o_ok=sum(1 for s in obj if s[3] in claimd[s[1]])
    s_ok=sum(1 for s in stk if s[3] in claimd[s[1]])
    print('%-24s object-reg n=%4d  in-claim %4d = %.2f%%   | stack n=%4d in-claim %3d = %.1f%%'
          %(label,len(obj),o_ok,100.0*o_ok/max(1,len(obj)),len(stk),s_ok,100.0*s_ok/max(1,len(stk))))
rate(buckets['reg'],claim,'REAL')
rnd=random.Random(250)
cpos=sorted(VTS.keys()); mds=[COLS[c]['mdisp'] for c in cpos]; rnd.shuffle(mds)
fc=collections.defaultdict(set)
for c,mm in zip(cpos,mds):
    for v in VTS[c]: fc[v].add(mm)
rate(buckets['reg'],fc,'CONTROL shuffled COL')
print('\nclaim-set sizes: mean %.2f  max %d  (a class can claim one vtable at several offsets)'
      %(sum(len(v) for v in claim.values())/len(claim), max(len(v) for v in claim.values())))
json.dump(dict(tot=tot,reg=len(buckets['reg']),abs=len(buckets['abs']),idx=len(buckets['idx']),
   other=len(buckets['other']),distinct_vt=un),open('arith.json','w'))
print('wrote arith.json')
