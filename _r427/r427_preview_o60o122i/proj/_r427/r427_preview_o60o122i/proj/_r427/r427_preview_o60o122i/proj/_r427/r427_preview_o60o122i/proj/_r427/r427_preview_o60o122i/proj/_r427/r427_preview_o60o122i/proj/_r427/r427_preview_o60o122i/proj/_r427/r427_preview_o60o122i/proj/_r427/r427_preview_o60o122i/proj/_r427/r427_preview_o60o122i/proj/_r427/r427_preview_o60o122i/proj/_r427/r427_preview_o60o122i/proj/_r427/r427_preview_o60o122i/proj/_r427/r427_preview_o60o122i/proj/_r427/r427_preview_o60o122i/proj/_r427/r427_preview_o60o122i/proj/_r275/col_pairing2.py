import json,struct,collections,re
IMG='ra2bench/gamemd.exe'
b=open(IMG,'rb').read()
secs=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
      ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
      ('.detour',0xb93000,0x2718,0x497000,0x3000)]
TIVFT=0x7f9594
def sec_of(va):
    for nm,base,vsz,raw,rsz in secs:
        if base<=va<base+vsz: return nm,raw+(va-base)
    return None,None
def dw(va):
    nm,o=sec_of(va)
    return struct.unpack_from('<I',b,o)[0] if o is not None and o+4<=len(b) else None
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or name_re.match(b[o+8:o+8+200]) is None: return None
    return b[o+8:b.find(b'\0',o+8)].decode('ascii')
def core(n):
    if n.startswith('.?AV') or n.startswith('.?AU'): n=n[4:]
    if n.endswith('@@'): n=n[:-2]
    return n
cols=[]
for nm,base,vsz,raw,rsz in secs:
    if nm not in ('.rdata','.data'): continue
    for c in range(base,base+vsz-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None or dw(td)!=TIVFT: continue
        n=tdname(td)
        if n: cols.append((c,core(n),dw(c+4),dw(c+0x10)))
byname=collections.defaultdict(list)
for c,n,off,chd in cols: byname[n].append((c,off,chd))
print('COLs',len(cols),'names',len(byname))
print('per-name COL count histogram',dict(sorted(collections.Counter(len(v) for v in byname.values()).items())))
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
stat=collections.Counter(); bad=[]
mismatch_pair=[]
for k,c in cl.items():
    if not c.get('vtable_va'): continue
    vt=int(c['vtable_va'],16); col=int(c['col_va'],16)
    lst=byname.get(k,[])
    if not lst: stat['no_col']+=1; continue
    addrs=sorted(x[0] for x in lst)
    if dw(vt-4)==col:
        stat['OK(%d COLs)'%len(lst)]+=1
    else:
        stat['MIS(%d COLs)'%len(lst)]+=1
        mine=[x for x in lst if x[0]==col]
        foundcol=dw(vt-4)
        theirs=[x for x in lst if x[0]==foundcol]
        mismatch_pair.append((k,hex(vt),hex(col),mine[0][1] if mine else None,hex(foundcol) if foundcol else None,theirs[0][1] if theirs else None))
print(dict(sorted(stat.items())))
print('\nMIS offset(col_va) -> offset([vt-4]) mapping histogram:')
print(collections.Counter((r[3],r[5]) for r in mismatch_pair))
print('\nsamples:')
for r in mismatch_pair[:10]: print('  ',r)
# and for OK classes with >1 COL: which one did they pick?
okmulti=[(k,int(c['col_va'],16),sorted(x[0] for x in byname[k])) for k,c in cl.items() if c.get('vtable_va') and len(byname.get(k,[]))>1 and dw(int(c['vtable_va'],16)-4)==int(c['col_va'],16)]
print('\nOK classes having >1 COL:',len(okmulti))
for k,col,addrs in okmulti[:8]:
    mine=[x for x in byname[k] if x[0]==col][0]
    print('   %-28s col=0x%06x off=%d  family=%s offs=%s'%(k,col,mine[1],[hex(a) for a in addrs],[x[1] for x in byname[k]]))
