"""R239 m14b (corrected): the 34 .?A names with no COL (R238 todo 4).
Bug in m14: scan bound used size_of_raw_data vs virtual size mismatch; .data has
VirtualSize 0x367be4 > RawSize 0x6c000, so off_of(hi-1) returned None and the whole
.data scan was skipped. Fixed: scan every section by RAW extent (off = raw .. raw+rs).
Checks I1..I4 as before.
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; rd32=g['rd32']
names_col=set()
for p,c in COLS.items():
    t=rd32(p+0xc)
    nm=lib.cstr(t+8,200)
    if nm: names_col.add(nm)
print('I2 names reached from a COL: %d' % len(names_col))
DATA=lib.DATA
occ={}
for n,sva,vs,raw,rs,base in lib.SECS:
    if not rs: continue
    blob=DATA[raw:raw+rs]
    i=0
    while True:
        i=blob.find(b'.?A', i)
        if i<0: break
        z=blob.find(b'\x00', i, i+260)
        if z>0:
            s=blob[i:z]
            if all(32<=ch<127 for ch in s):
                va=base+i
                occ.setdefault(s,[]).append(va)
        i+=3
print('I1 distinct .?A byte strings in image: %d (occurrences %d)' % (len(occ), sum(len(v) for v in occ.values())))
uniq=set(occ)
diff=sorted(uniq-names_col)
print('I3 names with NO COL: %d' % len(diff))
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
T0,T1=lib.TEXT_VA0,lib.TEXT_VSZ_END
tb=lib.bytes_at(T0,T1-T0)
rows=[]
for s in diff:
    va=min(occ[s])
    tcnt=sum(tb.count(v.to_bytes(4,'little')) for v in occ[s])
    rows.append((s.decode('latin1'), va, tcnt, len(occ[s])))
for s,va,tc,oc in sorted(rows, key=lambda r:r[1]):
    print('   %08x occ=%-2d text_refs=%-2d %s' % (va, oc, tc, s[:70]))
ck('I1 difference == 34', len(rows)==34, '%d'%len(rows))
zero=sum(1 for r in rows if r[2]==0)
print('\nI4 zero .text references among the 34: %d ; nonzero: %d' % (zero, len(rows)-zero))
multi=sum(1 for r in rows if r[3]>1)
print('   occurring at >1 address: %d' % multi)
ck('I4 distinguishable set', zero>0 and multi>0, 'zero=%d multi=%d'%(zero,multi))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
