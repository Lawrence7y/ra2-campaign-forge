"""R239 m15: do the 34 COL-less type descriptors appear as BCD pTypeDescriptor values?
A TypeDescriptor struct starts 8 bytes before the mangled name.
Checks
  J1 census of the 34 reproduced
  J2 for each, whether its TD base address (name-8) occurs as the pTypeDescriptor field of a
     BCD record; count and list
  J3 for each such BCD, which TDs hold it in their BCA (i.e. it IS a base of some class)
  J4 split of the 34: base-class-only vs truly unreferenced
Controls
  X1 look for the *name address* instead of the TD address -> expect 0 (that is what m14 did)
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; rd32=g['rd32']; sec_of=g['sec_of']
names_col=set()
for p,c in COLS.items():
    nm=lib.cstr(rd32(p+0xc)+8,200)
    if nm: names_col.add(nm)
DATA=lib.DATA; occ={}
for n,sva,vs,raw,rs,base in lib.SECS:
    if not rs: continue
    blob=DATA[raw:raw+rs]; i=0
    while True:
        i=blob.find(b'.?A', i)
        if i<0: break
        z=blob.find(b'\x00', i, i+260)
        if z>0:
            s=blob[i:z]
            if all(32<=ch<127 for ch in s): occ.setdefault(s,[]).append(base+i)
        i+=3
diff=sorted(set(occ)-names_col)
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
ck('J1 census 34', len(diff)==34, '%d'%len(diff))
# index all BCDs by scanning every TD's BCA array
td2bca={}
for p,c in COLS.items():
    if rd32(p+4)!=0: continue
    chd=rd32(p+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    td2bca.setdefault(c['td'],(num,bca))
bcd2holders=collections.defaultdict(set)
for td,(num,bca) in td2bca.items():
    for i in range(num):
        b=rd32(bca+4*i)
        if b: bcd2holders[b].add(td)
print('distinct BCD records referenced by BCA arrays: %d' % len(bcd2holders))
rows=[]
for s in diff:
    va=min(occ[s]); tdaddr=va-8
    hits=[b for b in bcd2holders if rd32(b)==tdaddr]
    rows.append((s.decode('latin1'), va, tdaddr, hits))
covered=[r for r in rows if r[3]]
print('\nJ2 the 34 with a BCD pointing at them: %d/%d' % (len(covered), len(rows)))
for s,va,td,h in rows:
    print('   %08x td=%08x  %-56s BCDs=%d holders=%s' %
          (va, td, s[:56], len(h), sorted(n for b in h for n in bcd2holders[b])[:3] if h else []))
ck('J2 most of the 34 are base-only TDs', len(covered)==34, '%d/34'%len(covered))
# X1
xhits=0
for s,va,td,h in rows:
    if any(rd32(b)==va for b in bcd2holders): xhits+=1
print('\nX1 BCDs pointing at the NAME address (not the TD): %d (expected 0)' % xhits)
ck('X1 control: name-address search finds nothing', xhits==0, '%d'%xhits)
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
