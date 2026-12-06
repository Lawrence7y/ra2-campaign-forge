"""R250 m14 (main): independent recomputation of every A1 audit objection
(§2.12 rule D -- auditor conclusions are not adopted without main-session recompute).
V1 m3 D=0 bucket polluted by absolute-address indirect calls (audit claims 3093).
V2 the 145 extras are 'mov reg, <vtable>' address loads; 4564 = mem-destination census.
V3 claim(V) size is identically 1 -> m5 T1 == m4 (audit says my m5 docstring is wrong).
V4 the 72.73% vs 43.16% comparison is a zero-baseline artifact; the honest statistic is
   restricted to D != 0.
V5 base-subobject attribution 45/1165 is within a marginal-matched null.
V6 chain first-hop stratified by depth (audit says the 66.94% reverses when stratified).
This script only re-reads the .text once with disasm_lite (64KB blocks)."""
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
REG=('eax','ebx','ecx','edx','esi','edi','ebp','esp'); OBJ=REG[:6]; STK=('esp','ebp')
RX1=re.compile(r'^(?:byte |word |dword )?ptr \[(\w+)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$')
RXABS=re.compile(r'^(?:byte |word |dword )?ptr \[(0x[0-9a-f]+)\]$')
CH=0x10000
stores=[]; loads=0; nins=0
abs_calls=0; calldisp=collections.Counter(); calldisp_fix=collections.Counter()
WRITE={'mov','movzx','movsx','lea','add','sub','xor','and','or','pop','inc','dec','imul','shl','shr','neg','not','xchg'}
chains=[]
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    env={}
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        nins+=1
        osp=ops.split(', ')
        # --- V1: m3-style regex (any \w+ base, no REG membership test)
        if mn in ('call','jmp') and ops.startswith('dword ptr ['):
            m=re.match(r'dword ptr \[(\w+)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$',ops)
            if m:
                calldisp[int(m.group(2),0) if m.group(2) else 0]+=1
                if m.group(1) not in REG: abs_calls+=1
                else: calldisp_fix[int(m.group(2),0) if m.group(2) else 0]+=1
        # --- V2: install sites
        if ', 0x' in ops and mn=='mov':
            try: imm=int(ops.rsplit(', ',1)[1],16)
            except ValueError: imm=None
            if imm is not None and imm in VT:
                lhs=ops.rsplit(', ',1)[0]
                if '[' not in lhs: loads+=1
                else:
                    m=RX1.match(lhs)
                    if m and m.group(1) in REG:
                        d=int(m.group(3),0) if m.group(3) else 0
                        if m.group(2)=='-': d=-d
                        stores.append((a,imm,('reg',m.group(1),d)))
                    elif RXABS.match(lhs): stores.append((a,imm,('abs',)))
                    else: stores.append((a,imm,('other',lhs)))
        # --- V6: chains
        if mn=='mov' and len(osp)==2 and osp[0] in REG:
            m=RX1.match(osp[1])
            if m and m.group(1) in REG:
                d=int(m.group(3),0) if m.group(3) else 0
                if m.group(2)=='-': d=-d
                env[osp[0]]=env.get(m.group(1),())+(d,)
            else: env.pop(osp[0],None)
        elif mn in ('call','jmp'):
            m=RX1.match(osp[0])
            if m and m.group(1) in REG and m.group(1) in env:
                d=int(m.group(3),0) if m.group(3) else 0
                if m.group(2)=='-': d=-d
                chains.append((a,mn,env[m.group(1)],d))
            if mn=='call':
                for r in ('eax','ecx','edx'): env.pop(r,None)
        elif mn in WRITE and osp and osp[0] in REG:
            env.pop(osp[0],None)
        if mn in ('ret','retn','int3'): env={}
print('V0 instr %d (expect 1150117)'%nins)
print('\nV1 m3-style call/jmp disp: total %d ; D=0 %d ; of which ABSOLUTE-base misparsed %d'
      %(sum(calldisp.values()),calldisp.get(0,0),abs_calls))
print('   fixed (REG membership enforced): total %d ; D=0 %d  => audit 3093 check: %d'
      %(sum(calldisp_fix.values()),calldisp_fix.get(0,0),calldisp.get(0,0)-calldisp_fix.get(0,0)))
print('\nV2 vtable-imm mov: mem-store %d ; pure reg LOAD %d ; total %d'
      %(len(stores),loads,len(stores)+loads))
F=collections.Counter(s[2][0] for s in stores)
print('   forms:',dict(F),' -> reg+abs+other == stores:',sum(F.values())==len(stores))
print('   R249 4564 mem-destination reconciliation: mem-store count == 4564 ?',len(stores)==4564)
print('\nV3 claim(V) size histogram:',collections.Counter(len(v) for v in claim.values()))
single=[s for s in stores if s[2][0]=='reg']
obj=[s for s in single if s[2][1] in OBJ]; stk=[s for s in single if s[2][1] in STK]
def hit(sub,cd): return sum(1 for s in sub if s[2][2] in cd[s[1]])
print('\nV4  object-reg %d ; in-claim %d = %.2f%%'%(len(obj),hit(obj,claim),100.0*hit(obj,claim)/len(obj)))
z=[s for s in obj if s[2][2]==0]; nz=[s for s in obj if s[2][2]!=0]
print('    D==0  %d ; in-claim %d = %.2f%%   (0 is the mdisp of 954/1214 COL)'%(len(z),hit(z,claim),100.0*hit(z,claim)/len(z)))
print('    D!=0  %d ; in-claim %d = %.2f%%  <-- honest statistic'%(len(nz),hit(nz,claim),100.0*hit(nz,claim)/len(nz)))
# marginal-matched null: resample the D distribution over the same sites, 200 trials
rnd=random.Random(250); Ds=[s[2][2] for s in nz]; tot=0; best=0
for t in range(200):
    sh=Ds[:]; rnd.shuffle(sh)
    h=sum(1 for s,d in zip(nz,sh) if d in claim[s[1]]); tot+=h; best=max(best,h)
mu=tot/200.0
print('    marginal-matched null (200 shuffles of D): mean %d (%.2f%%) max %d'%(round(mu),100.0*mu/len(nz),best))
print('    z = %.2f'%((hit(nz,claim)-mu)/ (len(nz)*0.0687*(1-0.0687))**0.5))
# V4b confusion matrix D -> claim offset
cm=collections.Counter()
for s in nz:
    cd=claim[s[1]]
    cm[(s[2][2], tuple(sorted(cd)))]+=1
print('\n    confusion (store D -> claim set of the stored vtable), top14:')
for (d,cs),n in cm.most_common(14): print('       D=%-6s claim=%-10s %4d'%(hex(d),cs,n))
# V5 base-subobject attribution with marginal-matched null
recs_by_ptd=collections.defaultdict(list)
for td in P:
    for r in P[td]['recs']:
        if r['ptd']: recs_by_ptd[r['ptd']].append((td,r['mdisp'] or 0))
vtoff={}
for c,vs in VTS.items():
    for v in vs: vtoff[v]=(COLS[c]['td'],COLS[c]['mdisp'])
mis=[s for s in single if s[2][2] not in claim[s[1]]]
def att(sub):
    h=0; h0=0
    for a,imm,f in sub:
        td=vtoff[imm][0]; d=f[2]
        for (ctd,mdsp) in recs_by_ptd.get(td,()):
            if mdsp==d:
                h+=1
                if d==0: h0+=1
                break
    return h,h0
h,h0=att(mis)
print('\nV5 mismatched single-reg installs %d ; base-subobject hit %d (of which D==0: %d)'%(len(mis),h,h0))
rnd2=random.Random(251); acc=0; bst=0
for t in range(200):
    Ds2=[s[2][2] for s in mis]; rnd2.shuffle(Ds2)
    hh,_=att([(s[0],s[1],(s[2][0],s[2][1],d)) for s,d in zip(mis,Ds2)]); acc+=hh; bst=max(bst,hh)
print('    marginal-matched null: mean %.1f  max %d  => real %d is %s'%(acc/200.0,bst,h,'inside null' if h<=bst else 'outside null'))
print('\nV6 chain depth stratified first-hop:')
L=collections.defaultdict(collections.Counter)
for a,m,ch,k in chains: L[len(ch)][ch[0]]+=1
print('    depth histogram:',dict(collections.Counter(len(ch) for a,m,ch,k in chains)))
for d in sorted(L):
    c=L[d]; n=sum(c.values())
    print('    depth %d n=%5d  D=0 %5d (%.1f%%)  D=4 %4d  D=8 %4d  D=12 %4d  top3 %s'
          %(d,n,c.get(0,0),100.0*c.get(0,0)/n,c.get(4,0),c.get(8,0),c.get(12,0),[(hex(k),v) for k,v in c.most_common(3)]))
json.dump(dict(nins=nins,stores=len(stores),loads=loads,forms=dict(F),abs_calls=abs_calls,
  calldisp0=calldisp.get(0,0),calldisp_fix0=calldisp_fix.get(0,0),
  obj=len(obj),obj_hit=hit(obj,claim),nz=len(nz),nz_hit=hit(nz,claim),
  z_hit=len(z),z_hitc=hit(z,claim),mis=len(mis),mis_hit=h,mis_hit0=h0),
  open('auditverify.json','w'))
print('wrote auditverify.json')
