import json,collections,sys,struct
sys.path.insert(0,'_r275')
exec(open('_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
cols=scan_col(0x7f9594); vts=scan_vt(cols)
def norm(nm):
    n=nm
    if n.startswith('.?AV'): n=n[4:]
    elif n.startswith('?AV'): n=n[3:]
    elif n.startswith('.?AU'): n=n[4:]
    if n.endswith('@@'): n=n[:-2]
    return n
fam=collections.defaultdict(list)
for va,(td,nm,off) in cols.items(): fam[norm(nm)].append(va)
d=json.load(open('out/reverse/symbols.json'))['classes']
S={k:c for k,c in d.items() if c.get('vtable_va')}
ok=0;bad=[]
for k,c in S.items():
    col=int(c['col_va'],16); vs=fam.get(norm(k))
    if not vs: bad.append((k,'no fam')); continue
    if col==min(vs): ok+=1
    else: bad.append((k,hex(col),[hex(x) for x in sorted(vs)]))
print('auditor-norm 口径: col_va == family-min COL : %d / %d  (bad %d)'%(ok,len(S),len(bad)))
print('bad sample',bad[:5])
# now the 88-mismatch subset specifically
mis=[]
for k,c in S.items():
    vt=int(c['vtable_va'],16)
    if dw(vt-4)!=int(c['col_va'],16): mis.append(k)
print('88 subset size (recomputed)',len(mis))
ok2=sum(1 for k in mis if int(S[k]['col_va'],16)==min(fam[norm(k)]))
print('88 条里 col_va == family-min COL :',ok2,'/',len(mis))
