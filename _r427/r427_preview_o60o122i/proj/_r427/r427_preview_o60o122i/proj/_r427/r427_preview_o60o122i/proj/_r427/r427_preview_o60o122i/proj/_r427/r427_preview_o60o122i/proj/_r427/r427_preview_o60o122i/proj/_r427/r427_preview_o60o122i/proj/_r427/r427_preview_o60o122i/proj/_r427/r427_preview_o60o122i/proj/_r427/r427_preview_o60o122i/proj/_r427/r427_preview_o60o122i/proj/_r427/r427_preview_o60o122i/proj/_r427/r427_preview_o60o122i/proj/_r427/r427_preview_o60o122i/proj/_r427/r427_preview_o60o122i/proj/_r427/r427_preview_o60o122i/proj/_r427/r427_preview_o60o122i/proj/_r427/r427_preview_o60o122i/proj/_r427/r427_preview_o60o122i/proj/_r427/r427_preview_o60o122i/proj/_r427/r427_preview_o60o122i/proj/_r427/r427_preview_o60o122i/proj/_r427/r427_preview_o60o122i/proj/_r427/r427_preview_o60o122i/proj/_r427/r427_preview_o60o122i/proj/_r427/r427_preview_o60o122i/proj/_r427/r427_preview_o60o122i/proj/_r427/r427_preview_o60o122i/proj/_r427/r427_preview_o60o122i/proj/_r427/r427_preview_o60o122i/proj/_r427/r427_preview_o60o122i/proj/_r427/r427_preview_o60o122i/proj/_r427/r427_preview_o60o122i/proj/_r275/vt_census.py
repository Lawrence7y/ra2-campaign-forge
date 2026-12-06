# R275: independent vtable census from bytes only.
# A "vtable" here = a dword-aligned address V in .rdata/.data such that
#   dword[V-4] = C, and C is a plausible MSVC COL: dword[C+0xc] = T where dword[T] = type_info vftable,
#   and [T+8..] is a printable .?AV mangled name; plus dword[V] is a code address in .text.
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
def name_of_td(td):
    nm,o=sec_of(td)
    if o is None: return None
    end=b.find(b'\0',o+8,o+8+200)
    if end<0: return None
    s=b[o+8:end]
    try: return s.decode('ascii')
    except: return None
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def is_col(c):
    if c is None: return None
    td=dw(c+0xc)
    if td is None or dw(td)!=TIVFT: return None
    nm,o=sec_of(td)
    if o is None: return None
    if not name_re.match(b[o+8:o+8+200]): return None
    return td

# scan .rdata and .data dword-aligned
found={}   # vt -> (col, tdname)
for nm,base,vsz,raw,rsz in secs:
    if nm not in ('.rdata','.data'): continue
    for va in range(base,base+vsz-4,4):
        v0=dw(va)
        if v0 is None: continue
        sn,_=sec_of(v0)
        if sn!='.text': continue          # vtable[0] must be code
        c=dw(va-4)
        if c is None: continue
        td=is_col(c)
        if td is None: continue
        found[va]=(c,name_of_td(td))
print('BYTE-LEVEL vtable candidates:',len(found))
classes=collections.defaultdict(list)
for vt,(c,n) in found.items(): classes[n].append(vt)
print('distinct type names:',len(classes))
multi=collections.Counter(len(v) for v in classes.values())
print('vtables per type name histogram:',dict(sorted(multi.items())))

d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
sym={int(c['vtable_va'],16):(k,c) for k,c in cl.items() if c.get('vtable_va')}
print('\nsymbols.json vtables:',len(sym))
print('census ∩ symbols:',len(set(found)&set(sym)))
print('census-only (not in symbols.json):',len(set(found)-set(sym)))
print('symbols-only:',len(set(sym)-set(found)))
cn=[vt for vt in set(found)-set(sym)]
print('census-only sample:',[(hex(v),found[v][1]) for v in sorted(cn)[:8]])
so=[(hex(v),sym[v][0]) for v in sorted(set(sym)-set(found))]
print('symbols-only sample:',so[:8])
# for the 88 COL mismatch classes, does census agree that vt-4 is their col?
mis=[]
for k,c in cl.items():
    if not c.get('vtable_va'): continue
    vt=int(c['vtable_va'],16); col=int(c['col_va'],16)
    if dw(vt-4)!=col: mis.append((k,vt,col,dw(vt-4)))
agree=sum(1 for k,vt,col,p in mis if found.get(vt,(None,None))[0]==p)
print('\nMIS 88: census [vt-4]==found col:',agree)
# how many vtables does each MIS class really have (by type name)?
mc=collections.Counter()
for k,vt,col,p in mis:
    n=found.get(vt,(None,None))[1]
    mc[len(classes.get(n,[]))]+=1
print('MIS classes: distinct-vtable-count histogram',dict(mc))
nc=collections.Counter()
for k,c in cl.items():
    if not c.get('vtable_va'): continue
    vt=int(c['vtable_va'],16)
    if dw(vt-4)==int(c['col_va'],16):
        n=found.get(vt,(None,None))[1]
        nc[len(classes.get(n,[]))]+=1
print('OK classes:   distinct-vtable-count histogram',dict(nc))
