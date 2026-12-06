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
k='?$DynamicVectorClass@PAUControlNode@@'
print('norm(k)=',repr(norm(k)),' in fam?',norm(k) in fam)
miss=[x for x in S if norm(x) not in fam]
print('miss count',len(miss))
print('miss[0]',repr(miss[0]),'norm',repr(norm(miss[0])))
print('len fam keys with same prefix',[repr(x) for x in fam if x.startswith(norm(miss[0])[:20])][:5])
print('equal?',norm(miss[0])== [x for x in fam if x.startswith(norm(miss[0])[:20])][0] if [x for x in fam if x.startswith(norm(miss[0])[:20])] else None)
a=norm(miss[0]); b=[x for x in fam if x.startswith(a[:20])][0]
print(len(a),len(b),a.encode()==b.encode())
for i,(x,y) in enumerate(zip(a,b)):
    if x!=y: print('first diff at',i,repr(x),repr(y)); break
