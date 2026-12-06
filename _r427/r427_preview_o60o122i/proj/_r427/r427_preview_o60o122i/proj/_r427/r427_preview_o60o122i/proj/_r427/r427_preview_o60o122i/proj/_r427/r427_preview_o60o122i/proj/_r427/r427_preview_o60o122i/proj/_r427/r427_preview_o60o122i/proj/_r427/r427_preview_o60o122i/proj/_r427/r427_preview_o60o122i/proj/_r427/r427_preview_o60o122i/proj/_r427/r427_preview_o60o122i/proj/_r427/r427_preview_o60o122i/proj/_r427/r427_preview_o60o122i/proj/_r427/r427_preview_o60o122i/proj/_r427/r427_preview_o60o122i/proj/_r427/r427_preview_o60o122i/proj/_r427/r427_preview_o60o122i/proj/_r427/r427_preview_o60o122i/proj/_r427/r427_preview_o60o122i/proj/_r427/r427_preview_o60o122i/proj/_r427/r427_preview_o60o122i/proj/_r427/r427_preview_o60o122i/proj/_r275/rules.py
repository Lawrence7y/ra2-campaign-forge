import json,struct,collections,re,sys
sys.path.insert(0,'_r275')
from common import B,SECS,TIVFT,sec_of,dw,raw_span
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT: return None
    if not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
cols={}
for sname in ('.rdata','.data'):
    base,span=raw_span(sname)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: cols[c]=(n,dw(c+4),dw(c+0x10))
vts={}
for sname in ('.rdata','.data'):
    base,span=raw_span(sname)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in cols: vts[va]=(p,cols[p][0])
famc=collections.defaultdict(list); famv=collections.defaultdict(list)
for c,(n,off,chd) in cols.items(): famc[core(n)].append(c)
for v,(p,n) in vts.items(): famv[core(n)].append(v)
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
S=[(k,c) for k,c in cl.items() if c.get('vtable_va')]
res=collections.Counter()
for k,c in S:
    vt=int(c['vtable_va'],16); col=int(c['col_va'],16)
    fc=sorted(famc[k]); fv=sorted(famv[k])
    res['COL_is_min_addr' if col==min(fc) else ('COL_is_max_addr' if col==max(fc) else 'COL_mid')]+=1
    res['VT_is_max' if vt==max(fv) else 'VT_not_max']+=1
    res['VT_col_eq_min' if dw(vt-4)==min(fc) else ('VT_col_eq_max' if dw(vt-4)==max(fc) else 'VT_col_mid')]+=1
    # primary COL = offset 0
    pri=[x for x in fc if cols[x][1]==0]
    res['COL_is_primary(off0)' if col in pri else 'COL_not_primary']+=1
    res['VT_col_is_primary' if dw(vt-4) in pri else 'VT_col_not_primary']+=1
for k in sorted(res): print('  %-26s %d'%(k,res[k]))
print()
# combined: how many classes have exactly one COL (trivially consistent)
one=sum(1 for k,c in S if len(famc[k])==1)
print('families with exactly 1 COL:',one,' with >=2:',len(S)-one)
print('of >=2: col==[vt-4]:',sum(1 for k,c in S if len(famc[k])>1 and int(c['col_va'],16)==dw(int(c['vtable_va'],16)-4)))
# Multi-COL families: order of offsets vs addresses
print('\nsample multi-COL families (addr,offset):')
for k,c in S:
    fc=sorted(famc[k])
    if len(fc)>2:
        print('   %-30s vt=0x%06x col=0x%06x  %s'%(k,int(c['vtable_va'],16),int(c['col_va'],16),
              [(hex(x),cols[x][1]) for x in fc]))
        if sum(1 for kk,_ in S if len(famc[kk])>2)>8: pass
    if k>='C': break
