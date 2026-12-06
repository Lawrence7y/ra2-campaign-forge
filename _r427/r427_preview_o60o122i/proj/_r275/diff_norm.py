import json,collections,sys,struct
sys.path.insert(0,'_r275')
src=open('_r275/d_a12.py').read().split("print('\\n== A1 census")[0]
exec(src)
cols=scan_col(0x7f9594)
print('auditor scan COL',len(cols))
def norm(nm):
    n=nm
    if n.startswith('.?AV'): n=n[4:]
    elif n.startswith('?AV'): n=n[3:]
    elif n.startswith('.?AU'): n=n[4:]
    if n.endswith('@@'): n=n[:-2]
    return n
fams=set(norm(v[1]) for v in cols.values())
print('auditor families',len(fams))
d=json.load(open('out/reverse/symbols.json'))['classes']
S={k:c for k,c in d.items() if c.get('vtable_va')}
keys=set(S)
print('symbols keys',len(keys))
miss=sorted(keys-fams)
print('missing',len(miss),miss[:5])
# look at one
k=miss[0]
print('symbols key repr',repr(k))
# find a COL whose norm is close
cand=[v for v in cols.values() if k[:12] in repr(v[1])][:3]
print('close COL names',[repr(c[1]) for c in cand])
