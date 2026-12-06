"""R250 m6: reconcile the install count with R249 and attribute the 27% mismatches.
R1 reconciliation: R249 reported 4564 store sites / 1008 vtables; m5 got 4272 / 912 with
   the pattern 'mov dword ptr [reg(+disp)], IMM'.  Delta must be fully accounted for:
   count separately (a) moves with an INDEXED destination [reg+reg*4(+disp)] (BCA array
   init) and (b) non-mov mnemonics.  Claim: (a)+(b) == 4564-4272 = 292.
R2 attribution: for each install (a, V, D) with D not in claim(V), test the base-subobject
   reading: exists class C and record r in BCA(C) with r.ptd == owner(V).td and r.mdisp == D.
   If yes, the site is 'derived object installs its base's vtable at the base offset'.
   Controls: P4 shuffle the (ptd,mdisp) pairs inside each class -> attribution must collapse;
             P5 same test against D+4/D-4 -> must be much weaker than exactly D.
OOM: disasm_lite 64KB blocks only."""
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
claim=collections.defaultdict(set); vtoff={}
for c,vs in VTS.items():
    td=COLS[c]['td']; off=COLS[c]['mdisp']
    for v in vs: claim[v].add(off); vtoff[v]=(td,off)
VT=set(claim)
REG=r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
RXPLAIN=re.compile(r'dword ptr \['+REG+r'(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$')
RXIDX=re.compile(r'dword ptr \[(.*)\]$')
CH=0x10000
plain=[]; indexed=[]; nonmov=collections.Counter(); nins=0
TOT=set()
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        nins+=1
        if ', 0x' not in ops: continue
        try: imm=int(ops.rsplit(', ',1)[1],16)
        except ValueError: continue
        if imm not in VT: continue
        lhs=ops.rsplit(', ',1)[0]; TOT.add(a)
        if mn!='mov': nonmov[mn]+=1; continue
        m=RXPLAIN.match(lhs)
        if m: plain.append((a,imm,int(m.group(1),0) if m.group(1) else 0)); continue
        mi=RXIDX.match(lhs)
        if mi: indexed.append((a,imm,mi.group(1)))
print('R1 reconcile: total imm-store sites %d ; plain %d ; indexed %d ; non-mov %d'
      %(len(TOT),len(plain),len(indexed),sum(nonmov.values())))
print('   non-mov mnemonics:',nonmov.most_common(8))
print('   distinct vtables: plain %d ; plain+indexed %d ; (R249 said 4564 sites / 1008 vtables)'
      %(len({x[1] for x in plain}),len({x[1] for x in plain+indexed})))
print('   CHECK plain+indexed+nonmov == TOT:', len(plain)+len(indexed)+sum(nonmov.values())==len(TOT))
print('   indexed lhs samples:',[x[2] for x in indexed[:8]])

# ---- R2 attribution
recs_by_ptd=collections.defaultdict(list)     # ptd -> [(class td, mdisp)]
for td in P:
    for r in P[td]['recs']:
        if r['ptd']: recs_by_ptd[r['ptd']].append((td, r['mdisp'] or 0))
def attrib(sites, pairmap, label, dshift=0):
    hit=0; miss=0; ex=collections.Counter()
    for a,imm,d in sites:
        if d in claim[imm]: continue
        owner_td, owner_off = vtoff[imm]
        ok=False
        for (ctd,mdsp) in pairmap.get(owner_td,()):
            if mdsp == d+dshift: ok=True; ex[(ctd,mdsp)]+=1; break
        if ok: hit+=1
        else: miss+=1
    print('%-30s mismatched installs attributed %d / %d = %.2f%%  (miss %d)'
          %(label,hit,hit+miss,100.0*hit/max(1,hit+miss),miss))
    return hit,miss
mis=[s for s in plain if s[2] not in claim[s[1]]]
print('\nR2 mismatched installs %d of %d'%(len(mis),len(plain)))
attrib(plain, recs_by_ptd, 'REAL base-subobject')
attrib(plain, recs_by_ptd, 'P5 D+4 shift', dshift=4)
attrib(plain, recs_by_ptd, 'P5 D-4 shift', dshift=-4)
# P4 control: shuffle mdisp within each class
rnd=random.Random(250)
shuf={}
for td in P:
    ms=[(r['mdisp'] or 0) for r in P[td]['recs']]; sh=rnd.sample(ms,len(ms))
    for r,m in zip(P[td]['recs'],sh): shuf.setdefault(r['ptd'],[]).append((td,m))
attrib(plain, shuf, 'P4 shuffled (ptd,mdisp)')
json.dump(dict(plain=[[a,hex(i),d] for a,i,d in plain], indexed=len(indexed),
  nonmov=dict(nonmov), total=len(TOT)), open('attrib.json','w'))
print('wrote attrib.json')
