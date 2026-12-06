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
print('auditor fam sizes',dict(sorted(collections.Counter(len(v) for v in fam.values()).items())))
d=json.load(open('out/reverse/symbols.json'))['classes']
S={k:c for k,c in d.items() if c.get('vtable_va')}
# what names does the auditor family have that start with '?$'
q=[k for k in fam if k.startswith('?$')]
print('families starting ?$ :',len(q), q[:3])
# symbols key for a missing one
k='?$DynamicVectorClass@PAUControlNode@@'
print('symbols key in fam?',k in fam)
print('candidate families containing DynamicVectorClass@PAUControlNode:',
      [x for x in fam if 'DynamicVectorClass' in x and 'ControlNode' in x][:3])
# so auditions  family name uses '?$' but symbols uses '?$' too? check repr
for x in [x for x in fam if 'ControlNode' in x][:3]: print(' fam repr',repr(x))
print('symbols repr',repr(k))
