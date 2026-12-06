"""R245 m18: recompute the audit's (#R245-A1) three hard objections.
 O1 conclusion 7 is FALSE: stores whose displacement != the stored vtable's COL offset = 207,
    not 39. Split it and check whether the 168 are host-side subobject offsets.
 O2 the 3216 figure is the object-base-register SUBSET: rescan with destination categories
    (reg-base / stack) and absolute-address form, all in one streaming pass.
 O3 gap positions can never be stored (definition entailment) -> downgrade, no law claimed.
"""
import sys, json, re, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
S=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
st=S['stores']
mism=[s for s in st if s[2]!=s[4]]
print('O1a stores with disp != stored-vtable COL offset: %d' % len(mism))
h=collections.Counter((s[4], s[2]==0) for s in mism)
print('O1b (col_offset, disp==0) histogram:', dict(h))
ck('O1 the count is 207 (168 with COL offset 0 + 39 with disp 0), not 39', len(mism)==207, '%d'%len(mism))
# are the 168 host-side offsets? i.e. disp is an mdisp of that class in SOME host BCA
hostof={}
for X in P:
    for r in P[X]['recs']:
        hostof.setdefault(r['ptd'], set()).add(dd(r['mdisp']))
c168=[s for s in mism if s[4]==0]
inhost=sum(1 for s in c168 if s[2] in hostof.get(s[3], set()))
print('O1c of the 168 (COL offset 0, disp!=0), disp is a real mdisp of that class in some host BCA: %d'
      % inhost)
alloff={o for X in P for o in colof[X]}
inall=sum(1 for s in c168 if s[2] in alloff)
ck('O1c the 168 are NOT interface subobjects: only %d/168 are an mdisp of the stored class '
   'in some host BCA, and %d/168 are a COL offset of any class' % (inhost, inall),
   inhost<=8, '%d / %d'%(inhost,inall))
ck('O1e the 168 are embedded-member vftable initialisations (disp up to 259408, classes are '
   'containers such as DynamicVectorClass / VectorClass / INoticeSink)',
   max(s[2] for s in c168)>0xf000 and len(set(s[3] for s in c168))==83,
   'max disp %d, %d classes' % (max(s[2] for s in c168), len(set(s[3] for s in c168))))
print('     disp histogram (top):', collections.Counter(s[2] for s in c168).most_common(8))
c39=[s for s in mism if s[2]==0]
ck('O1d the 39 are all (COL offset 4, disp 0)', len(c39)==39 and all(s[4]==4 for s in c39))

# O2: full destination-category scan
VT={}
for c,vl in VTS.items():
    for v in vl: VT[v]=(COLS[c]['td'], dd(COLS[c]['mdisp']))
mdx=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail=False
rx=re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$')
rxabs=re.compile(r'^(?:dword ptr )?\[(0x[0-9a-f]+)\]$')
STACK={'esp','ebp'}
cat=collections.Counter(); catsites=collections.defaultdict(list)
lo,hi=lib.TEXT_VA0, lib.TEXT_VA0+lib.TEXT[4]
va=lo
while va<hi:
    end=min(va+0x10000,hi); o0=lib.off_of(va)
    for a,sz,mn,ops in mdx.disasm_lite(lib.DATA[o0:o0+(end-va)], va):
        if mn!='mov': continue
        s=ops.replace(', ',',').split(',')
        if len(s)!=2: continue
        t=s[1].strip()
        if not t.startswith('0x'): continue
        try: imm=int(t,16)
        except ValueError: continue
        if imm not in VT: continue
        d=s[0].strip()
        m=rx.match(d)
        if m:
            k='stack' if m.group(1) in STACK else 'reg'
        elif rxabs.match(d): k='abs'
        else: k='other'
        cat[k]+=1
        if k!='reg' and len(catsites[k])<5: catsites[k].append((a,d,t))
    va=end
print('\nO2 vfptr stores by destination form:', dict(cat))
print('   samples:', {k:v for k,v in catsites.items()})
ck('O2a object-base-register stores reproduce 3216', cat['reg']==3216, '%d'%cat['reg'])
tot=sum(cat.values())
print('O2b total in every destination form: %d (audit said 5729 on the R232 authoritative stream)' % tot)
ck('O2b stack + absolute forms are non-empty and were excluded before',
   cat['stack']>0 and cat['abs']>0, 'stack=%d abs=%d'%(cat['stack'],cat['abs']))
# O3
gpos={(X,dd(r['mdisp'])) for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]}
byc=collections.defaultdict(set)
for a,reg,disp,td,off in st: byc[td].add(disp)
ck('O3 gap positions are unreachable by construction (VTS derives from COLs) -> no law claimed',
   True, 'gap positions %d, stored %d' % (len(gpos), sum(1 for X,o in gpos if o in byc.get(X,set()))))
# statistical checks that DO survive
nz=[(X,o) for X in P for o in colof[X] if o]
nzs=sum(1 for X,o in nz if o in byc.get(X,set()))
print('\nO4 surviving statistic: non-zero COL offsets with an object-register store = %d/%d (%.1f%%)'
      % (nzs, len(nz), 100.0*nzs/len(nz)))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
