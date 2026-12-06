"""R250 m5: two decisive tests in one pass.
T1 (install placement): a vtable V is claimed by the COLs whose VTS entry contains V
  (R237: COL dedup means several classes can share the same position record).  For an
  install site 'mov dword ptr [reg+D], V' the D must equal SOME claiming COL's mdisp.
  m4's naive test (D vs *the* COL found first) failed 1165/4272 only because of that
  multi-claim; T1 re-tests against the full claim set.
T2 (dispatch baseline): 'call [reg+D]' mass at D=4/8/12 means nothing unless compared
  with how often the displacement D appears at all in .text memory operands.  If 8/12 are
  just common struct offsets, the RTTI-interface reading of those sites is unsupported.
Controls: P1 random-immediate sweep (m4) already returns 0 sites -> no false installs.
          P3 shuffle COL mdisp across the COL table -> T1 match rate must collapse.
OOM: one disasm_lite pass over .text in 64KB blocks."""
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
REG=r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
RXS=re.compile(r'dword ptr \['+REG+r'(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$')
RXANY=re.compile(r'\[(\w+)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]')
CH=0x10000
inst=[]; alldisp=collections.Counter(); calldisp=collections.Counter(); nins=0
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        nins+=1
        for m in RXANY.finditer(ops):
            alldisp[int(m.group(2),0) if m.group(2) else 0]+=1
        if mn in ('call','jmp') and ops.startswith('dword ptr ['):
            m=RXS.match(ops)
            if m: calldisp[int(m.group(1),0) if m.group(1) else 0]+=1
        if mn=='mov' and ', 0x' in ops:
            try: imm=int(ops.rsplit(', ',1)[1],16)
            except ValueError: continue
            if imm in VT:
                m=RXS.match(ops.rsplit(', ',1)[0])
                if m: inst.append((a,imm,int(m.group(1),0) if m.group(1) else 0))
print('instr %d ; install sites %d ; distinct vtable %d ; mem-operand refs %d'
      %(nins,len(inst),len({s[1] for s in inst}),sum(alldisp.values())))

def t1(claimd,label):
    ok=0; bad=collections.Counter(); badn=0
    for a,imm,d in inst:
        if d in claimd[imm]: ok+=1
        else: bad[d]+=1; badn+=1
    print('%-22s T1 install D in claim-set: %d/%d = %.2f%%  mismatched %d topD %s'
          %(label,ok,len(inst),100.0*ok/len(inst),badn,[(hex(k),v) for k,v in bad.most_common(6)]))
    return ok,badn
t1(claim,'REAL')
# P3 control: shuffle mdisp among COL positions
rnd=random.Random(250)
cpos=sorted(VTS.keys()); mds=[COLS[c]['mdisp'] for c in cpos]
rnd.shuffle(mds)
fakecol={c:m for c,m in zip(cpos,mds)}
fc=collections.defaultdict(set)
for c,vs in VTS.items():
    for v in vs: fc[v].add(fakecol[c])
t1(fc,'P3 SHUFFLED COL mdisp')

print('\nT2: displacement baseline (all mem operands) vs indirect call mass')
tot=sum(alldisp.values()); ctot=sum(calldisp.values())
rows=[]
for d in (0,4,8,12,16,20,24,0x2c,0x48,0x84):
    b=100.0*alldisp.get(d,0)/tot; k=100.0*calldisp.get(d,0)/ctot
    rows.append((d,alldisp.get(d,0),b,calldisp.get(d,0),k,k/b if b else 0))
    print('  disp %-5s base %6d (%5.2f%%)  call %5d (%5.2f%%)  enrichment x%.2f'
          %(hex(d),alldisp.get(d,0),b,calldisp.get(d,0),k,(k/b if b else 0)))
mdset=set()
for td in P:
    for r in P[td]['recs']: mdset.add(r['mdisp'] or 0)
print('\nglobal BCA mdisp set (%d):'%len(mdset),sorted(hex(x) for x in mdset))
nz=[d for d in calldisp if d!=0]
inm=[d for d in nz if d in mdset]
print('nonzero call disps: %d distinct ; also a BCA mdisp: %d ; call mass in BCA mdisps(nonzero) %.2f%%'
      %(len(nz),len(inm),100.0*sum(calldisp[d] for d in inm)/ctot))
json.dump(dict(nins=nins,nsites=len(inst),
  claim={hex(k):sorted(v) for k,v in claim.items()},
  alldisp={hex(k):v for k,v in alldisp.items()},
  calldisp={hex(k):v for k,v in calldisp.items()},
  inst=[(a,hex(i),d) for a,i,d in inst]),open('t12.json','w'))
print('wrote t12.json')
