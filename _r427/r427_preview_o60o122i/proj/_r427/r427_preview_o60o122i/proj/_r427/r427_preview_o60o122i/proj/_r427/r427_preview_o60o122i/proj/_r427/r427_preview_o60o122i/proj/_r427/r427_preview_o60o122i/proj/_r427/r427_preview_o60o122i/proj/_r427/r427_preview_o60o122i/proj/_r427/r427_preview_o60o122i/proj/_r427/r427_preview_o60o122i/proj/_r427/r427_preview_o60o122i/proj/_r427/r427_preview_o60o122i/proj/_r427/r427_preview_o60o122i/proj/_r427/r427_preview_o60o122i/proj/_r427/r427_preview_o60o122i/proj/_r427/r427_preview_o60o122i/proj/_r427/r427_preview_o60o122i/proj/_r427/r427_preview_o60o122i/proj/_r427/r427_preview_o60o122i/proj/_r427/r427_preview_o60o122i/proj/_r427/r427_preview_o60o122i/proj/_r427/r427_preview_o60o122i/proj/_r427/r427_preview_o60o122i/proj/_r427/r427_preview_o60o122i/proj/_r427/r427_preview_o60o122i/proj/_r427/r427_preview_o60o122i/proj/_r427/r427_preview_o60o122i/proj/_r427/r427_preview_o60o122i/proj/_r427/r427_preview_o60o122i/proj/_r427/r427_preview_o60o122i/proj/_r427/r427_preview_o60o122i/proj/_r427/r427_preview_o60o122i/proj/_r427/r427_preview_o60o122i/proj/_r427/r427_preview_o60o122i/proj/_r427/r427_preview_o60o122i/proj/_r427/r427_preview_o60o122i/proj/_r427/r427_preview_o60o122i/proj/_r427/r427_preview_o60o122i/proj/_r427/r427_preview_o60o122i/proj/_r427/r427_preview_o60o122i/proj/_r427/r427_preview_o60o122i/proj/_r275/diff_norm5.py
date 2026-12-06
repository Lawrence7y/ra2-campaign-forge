import json,collections,sys,struct
sys.path.insert(0,'_r275')
exec(open('_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
cols=scan_col(0x7f9594)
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
print('fam 里以 ?$DynamicVectorClass@PAUControlNode 开头的键:',[x for x in fam if 'PAUControlNode' in x])
# so symbols has ?$DynamicVectorClass@PAUControlNode but COL has ...@PAVControlNode? check COL names
q=[ (hex(v[0]),v[1]) for v in cols.values() if 'ControlNode' in v[1]]
print('COL 里带 ControlNode 的名字:',q[:8])
