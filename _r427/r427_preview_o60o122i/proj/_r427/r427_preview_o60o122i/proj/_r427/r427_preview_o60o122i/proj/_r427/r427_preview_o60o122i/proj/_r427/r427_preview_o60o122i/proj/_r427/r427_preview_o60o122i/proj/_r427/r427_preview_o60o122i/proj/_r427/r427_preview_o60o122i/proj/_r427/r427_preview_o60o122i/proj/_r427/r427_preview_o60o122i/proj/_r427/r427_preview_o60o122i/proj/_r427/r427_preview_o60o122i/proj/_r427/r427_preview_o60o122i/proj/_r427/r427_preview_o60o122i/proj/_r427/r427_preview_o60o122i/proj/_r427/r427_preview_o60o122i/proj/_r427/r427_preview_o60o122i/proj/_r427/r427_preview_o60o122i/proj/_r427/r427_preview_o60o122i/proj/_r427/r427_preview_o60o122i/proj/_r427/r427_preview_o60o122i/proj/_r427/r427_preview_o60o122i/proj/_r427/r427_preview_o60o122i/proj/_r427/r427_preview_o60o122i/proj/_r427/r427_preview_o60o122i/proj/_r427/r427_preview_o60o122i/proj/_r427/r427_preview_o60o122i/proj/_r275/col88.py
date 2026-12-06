import json,struct,collections
IMG='ra2bench/gamemd.exe'
b=open(IMG,'rb').read()
secs=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
      ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
      ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def off(va):
    for nm,base,vsz,raw,rsz in secs:
        if base<=va<base+vsz: return raw+(va-base)
    return None
def dw(va):
    o=off(va)
    return struct.unpack_from('<I',b,o)[0] if o is not None and o+4<=len(b) else None
def cstr(va,n=48):
    o=off(va)
    if o is None: return None
    end=b.find(b'\0',o,o+n)
    return b[o:end].decode('latin1') if end>0 else b[o:o+n].decode('latin1')
TIVFT=0x7f9594  # type_info vftable per symbols.json diagnostics
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
withvt=[(k,c) for k,c in cl.items() if c.get('vtable_va')]
def colfields(col):
    return [dw(col+4*i) for i in range(7)]
def is_td(va):
    return dw(va)==TIVFT
def colname(col):
    # try each dword-field as pTD
    for i in range(1,8):
        v=dw(col+4*i)
        if v and is_td(v): return i, cstr(v+8)
    return None,None
ok=[];mis=[]
for k,c in withvt:
    vt=int(c['vtable_va'],16); col=int(c['col_va'],16)
    (ok if dw(vt-4)==col else mis).append((k,vt,col))
print('OK',len(ok),'MIS',len(mis))
# 1: does col_va itself resolve to a COL with a valid TD?
cnt=collections.Counter()
for tag,lst in (('OK',ok),('MIS',mis)):
    c2=collections.Counter()
    for k,vt,col in lst:
        i,nm=colname(col)
        c2['tdfield=%s'%i]+=1
        c2['name_ok' if nm and nm.startswith('.?AV') else 'name_bad']+=1
    print(tag,'col_va resolves:',dict(c2))
# 2: for MIS, resolve [vt-4]
print('\n--- MIS [vt-4] resolution ---')
f=collections.Counter(); rows=[]
for k,vt,col in mis:
    p=dw(vt-4)
    i,nm=colname(p)
    f['tdfield=%s'%i]+=1
    f['name_ok' if nm and nm.startswith('.?AV') else 'name_bad']+=1
    rows.append((k,vt,col,p,i,nm))
print(dict(f))
print('first 12:')
for r in rows[:12]:
    print('  %-40s vt=0x%06x col=0x%06x [vt-4]=0x%06x td@+%s name=%s'%(r[0],r[1],r[2],r[3],r[4],r[5]))
# 3: do these names match the class? and do they match a DIFFERENT existing class's name?
names=[r[5] for r in rows if r[5]]
print('\nresolved names with .?AV prefix:',len(names),'of',len(rows))
same=collections.Counter()
for r in rows:
    nm=r[5]
    if not nm: same['no_name']+=1; continue
    # demangle-ish: name like .?AVFoo@@  -> Foo
    core=nm[4:-2] if nm.startswith('.?AV') and nm.endswith('@@') else nm
    same['name_equals_class' if core==r[0] else 'name_differs']+=1
    if core!=r[0]: same['diff_sample:'+core]+=1
print(dict(list(same.items())[:12]))
