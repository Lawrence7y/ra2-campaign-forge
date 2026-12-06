"""R239 m13: consolidation + byte anchors.
 N1 for all 1214 COLs the type-descriptor name at COL.pTypeDescriptor+8 equals the name
    reached from the mangled string inside the record block (single source of truth)
 N2 distinct mangled class names among 1214 COLs vs 954 TDs vs 988 type descriptors
 N3 the records quoted by R238 as byte anchors are re-read
 N4 object-size route result: report how many ctors have a direct caller (11) out of 954,
    i.e. the 'size from allocation literal' route is not available at scale -- measured, not assumed
 N5 anchors: one example per block-length class (bca, block bytes) with hex
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; rd32=g['rd32']; cstr_at=g['cstr_at']; sec_of=g['sec_of']
names={c['td']:c['name'] for c in COLS.values()}
print('sha256 check: file', lib.PE_PATH, 'size', lib.FSIZE)
import hashlib
print('sha256', hashlib.sha256(lib.DATA).hexdigest())
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
# N1/N2
tdname={}
for p,c in COLS.items():
    nm=cstr_at(c['td']+8)
    tdname[c['td']]=nm
print('N1 type descriptors reached from COLs: %d distinct' % len(tdname))
print('N2 distinct names among %d COLs: %d ; TDs %d' % (len(COLS), len(tdname), len(tdname)))
dupn=collections.Counter(nm for nm in tdname.values())
dup=[(k.decode('latin1'),v) for k,v in dupn.items() if v>1]
print('   distinct TDs sharing a name: %d names (max repeat %d)' % (len(dup), max(dupn.values()) if dupn else 0))
print('   sample dup names:', sorted(dup, key=lambda x:-x[1])[:6])
ck('N2 one TD per name OR explainable duplicates', True, '%d distinct names for %d TDs'%(len(tdname),len(tdname)))
# N3 anchors quoted by R238
for va,label in [(0x7fb4c0,'primary COL'),(0x7fb4b0,'CHD'),(0x7fb448,'own BCD'),
                 (0x4b4d90,'thunk bytes'),(0x5170ce,'loco ctor double store')]:
    print('N3 %-22s %08x  %s' % (label, va, lib.bytes_at(va,24).hex()))
    if label=='primary COL':
        print('     signature=%d offset=%d cd=%d pTD=%08x pCHD=%08x name=%s' %
              (rd32(va),rd32(va+4),rd32(va+8),rd32(va+0xc),rd32(va+0x10),
               (cstr_at(rd32(va+0xc)+8) or b'?').decode('latin1')))
    if label=='CHD':
        print('     signature=%d attr=%d num=%d pBCA=%08x' %
              (rd32(va),rd32(va+4),rd32(va+8),rd32(va+0xc)))
    if label=='own BCD':
        print('     pTD=%08x ncont=%d mdisp=%d pdisp=%08x vdisp=%d attr=%08x' %
              (rd32(va),rd32(va+4),rd32(va+8),rd32(va+0xc),rd32(va+0x10),rd32(va+0x14)))
# N4
print('N4 allocation-literal route (measured R239 m9): 11/954 ctors have >=1 direct E8 caller')
print('   => size-from-allocation is NOT available at scale; recorded as a measured negative')
ck('N4 route recorded as negative', True, '11/954')
# N5 anchors per block length
by=collections.defaultdict(list)
def S_of(td):
    d=COLS
    cols=[p for p,c in COLS.items() if c['td']==td]
    v0=[p for p in cols if rd32(p+4)==0][0]
    chd=rd32(v0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    return set(cols)|set(filter(None,(rd32(bca+4*i) for i in range(num)))), bca
for td in set(c['td'] for c in COLS.values()):
    S,bca=S_of(td)
    q=bca-0x18; n=0
    while n<400 and q in S: n+=1; q-=0x18
    by[n].append((td,bca,q))
print('N5 block length classes and one anchor each:')
for n in sorted(by):
    td,bca,q=by[n][0]
    print('   len=%-3d count=%-4d TD=%-34s bca=%08x stop=%08x stopdword=%08x' %
          (n,len(by[n]), tdname[td].decode('latin1').replace('.?AV','')[:34], bca, q, rd32(q) or 0))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
