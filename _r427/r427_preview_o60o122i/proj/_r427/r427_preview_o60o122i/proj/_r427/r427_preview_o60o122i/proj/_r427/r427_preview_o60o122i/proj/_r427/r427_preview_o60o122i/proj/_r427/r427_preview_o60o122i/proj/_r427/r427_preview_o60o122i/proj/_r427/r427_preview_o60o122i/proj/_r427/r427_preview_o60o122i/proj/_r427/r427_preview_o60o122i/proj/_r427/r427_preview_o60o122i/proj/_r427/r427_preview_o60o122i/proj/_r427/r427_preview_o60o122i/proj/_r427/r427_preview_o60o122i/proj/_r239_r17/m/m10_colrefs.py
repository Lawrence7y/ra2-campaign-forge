"""R239 m10: completeness of the vtable census via COL BACK-REFERENCES.
Every MSVC vtable is preceded by a dword = its COL address (v-4). If the multiset of dword
slots in .rdata/.data whose value is a COL address is EXACTLY {v-4 for v in VTS}, the census
of vtables is provably complete.
Checks
  V1 #dword slots (in .rdata/.data) holding a COL address == #vtables found by the v-4 rule
  V2 every such slot is v-4 for exactly one vtable, and every vtable has exactly one slot
  V3 for COLs referenced from .text as mov-imm (ctor sites) the count is reported separately
  V4 every COL has >=1 .rdata/.data dword reference OR >=1 .text immediate reference
Controls
  X1 also count slots holding a CHD address -> those must be counted separately and not be
     confused with the vtable marker
  X2 use a random set of 1214 fake COL addresses -> the rule must find 0 matches
"""
import sys, bisect, collections, random
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; VTS=g['VTS']; rd32=g['rd32']; SEC=g['SEC']; sec_of=g['sec_of']
names={c['td']:c['name'] for c in COLS.values()}
vts=set()
for c,vs in VTS.items():
    for v in vs: vts.add(v)
print('COL %d  vtables %d' % (len(COLS), len(vts)))
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
colset=set(COLS)
slots=collections.defaultdict(list)
nonv=0
for n in ('.rdata','.data'):
    lo,hi=SEC[n]
    for p in range(lo,hi-4,4):
        v=rd32(p)
        if v in colset:
            slots[v].append(p)
            if p+4 not in vts: nonv+=1
tot=sum(len(v) for v in slots.values())
print('V1 dword slots in .rdata/.data holding a COL address: %d ; distinct COLs referenced: %d/%d'
      % (tot, len(slots), len(COLS)))
ck('V1 slot count == vtable count', tot==len(vts), '%d vs %d'%(tot,len(vts)))
ck('V2 every slot is a vtable marker', nonv==0, '%d non-marker'%nonv)
multi=[(hex(k),len(v)) for k,v in slots.items() if len(v)>1]
print('COLs referenced by >1 slot: %d %s' % (len(multi), multi[:5]))
missing=[hex(c) for c in COLS if c not in slots]
print('COLs with NO .rdata/.data back-reference: %d %s' % (len(missing), missing[:8]))
# V3: text immediates referencing COL
T0,T1=lib.TEXT_VA0,lib.TEXT_VSZ_END
blob=lib.bytes_at(T0,T1-T0)
txt=collections.Counter()
for c in COLS:
    pat=c.to_bytes(4,'little')
    k=0
    while True:
        k=blob.find(pat,k)
        if k<0: break
        txt[c]+=1; k+=1
print('V3 distinct COLs with >=1 literal occurrence in .text: %d ; total literal occurrences %d'
      % (len(txt), sum(txt.values())))
v4=sum(1 for c in COLS if (c in slots or txt.get(c,0)>0))
print('V4 COLs with at least one reference (rdata slot or text literal): %d/%d' % (v4,len(COLS)))
ck('V4 every COL is referenced somewhere', v4==len(COLS), '%d/%d'%(v4,len(COLS)))
# X1 CHD slots
chds=set()
for c,d in COLS.items(): chds.add(d['chd'])
chs=0
for n in ('.rdata','.data'):
    lo,hi=SEC[n]
    for p in range(lo,hi-4,4):
        if rd32(p) in chds: chs+=1
print('X1 dword slots holding a CHD address: %d (must be reported separately from the %d vtable markers)' % (chs, tot))
ck('X1 CHD markers are a distinct population', chs==0, '%d'%chs)
# X2
rnd=random.Random(11); fake=set(rnd.getrandbits(32) for _ in range(1214))
hit=0
for n in ('.rdata','.data'):
    lo,hi=SEC[n]
    for p in range(lo,hi-4,4):
        if rd32(p) in fake: hit+=1
print('X2 random fake COL addresses matched: %d' % hit)
ck('X2 control clean', hit==0, '%d'%hit)
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
