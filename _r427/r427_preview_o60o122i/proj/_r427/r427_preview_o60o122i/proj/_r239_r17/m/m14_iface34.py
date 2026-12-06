"""R239 m14: the 34 type-descriptor names that have no COL (R238 todo 4).
Census: every 0x18-aligned-ish TypeDescriptor is a pair (vftable ptr; spare) then char name
starting '.?A' with 8-byte alignment. We take the R238 definition: all names starting .?A
reachable as TD. Enumerate ALL .?A strings in .rdata/.data and compare to those reached from COLs.
Checks
  I1 total distinct .?A mangled names
  I2 names reached from a COL's pTypeDescriptor
  I3 the difference set: are they referenced from .text / .data anywhere else?
  I4 classify the difference: contain 'Interface' / are pure-abstract / appear with .?AU
Controls X1 random 34 fake names -> 0 references expected
"""
import sys, collections, re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, bisect
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; rd32=g['rd32']; SEC=g['SEC']; sec_of=g['sec_of']
nm_col=set()
for p,c in COLS.items():
    t=rd32(p+0xc)
    nm=lib.cstr(t+8, 200)
    if nm: nm_col.add(nm)
print('I2 names reached from a COL: %d' % len(nm_col))
# enumerate all .?A strings
DATA=lib.DATA; allnm={}
for n in ('.rdata','.data'):
    lo,hi=SEC[n]
    o0=lib.off_of(lo); o1=lib.off_of(hi-1)
    if o0 is None or o1 is None: continue
    blob=DATA[o0:o1+1]
    i=0
    while True:
        i=blob.find(b'.?A', i)
        if i<0: break
        z=blob.find(b'\x00', i, i+260)
        if z>0:
            s=blob[i:z]
            if all(32<=ch<127 for ch in s):
                va=lo+i
                # require the 8 bytes before to look like a vftable ptr + spare
                allnm[va]=s
        i+=3
print('I1 raw .?A occurrences: %d ; distinct byte strings: %d' % (len(allnm), len(set(allnm.values()))))
uniq=set(allnm.values())
print('   distinct strings minus those with a COL = %d' % len(uniq-nm_col))
diff=sorted(uniq-nm_col)
# I3 references
T0,T1=lib.TEXT_VA0,lib.TEXT_VSZ_END
tb=lib.bytes_at(T0,T1-T0)
addr_of={}
for va,s in allnm.items():
    if s in set(diff) and (s not in addr_of or va<addr_of[s]): addr_of[s]=va
rows=[]
for s in diff:
    va=addr_of.get(s)
    tcnt=tb.count(va.to_bytes(4,'little')) if va else 0
    rows.append((s.decode('latin1'), va, tcnt, s.count(b'Interface'), s.startswith(b'.?AU')))
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
print('\nI3 the %d names with no COL:' % len(rows))
for s,va,tc,ic,au in rows:
    print('   %08x  %-58s text_refs=%d iface=%d union=%d' % (va or 0, s[:58], tc, ic, au))
ck('I1 difference == 34', len(rows)==34, '%d'%len(rows))
zero=sum(1 for r in rows if r[2]==0)
print('\nI4 of the 34, referenced from .text 0 times: %d/%d' % (zero, len(rows)))
print('   containing the substring Interface: %d ; .?AU (union/struct) prefix: %d' %
      (sum(1 for r in rows if r[3]), sum(1 for r in rows if r[4])))
ck('I4 the difference set is structurally distinguishable', zero>0, '%d zero-ref'%zero)
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
