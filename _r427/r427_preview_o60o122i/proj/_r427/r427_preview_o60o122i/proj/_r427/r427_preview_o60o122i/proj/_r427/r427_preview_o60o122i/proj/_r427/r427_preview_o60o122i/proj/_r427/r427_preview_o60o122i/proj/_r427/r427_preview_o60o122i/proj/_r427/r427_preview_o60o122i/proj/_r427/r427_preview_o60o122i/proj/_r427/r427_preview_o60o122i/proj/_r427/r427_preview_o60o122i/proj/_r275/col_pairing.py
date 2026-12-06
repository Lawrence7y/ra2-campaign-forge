# Discriminator: which COL does symbols.json's col_va actually pick, when a class has several?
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

# enumerate ALL COLs: 4-aligned in .rdata/.data with [c+0xc] -> TD whose [TD]==type_info vftable
cols=[]
for nm,base,vsz,raw,rsz in secs:
    if nm not in ('.rdata','.data'): continue
    for c in range(base,base+vsz-0x1c,4):
        if dw(c)!=0: continue            # signature 0
        td=dw(c+0xc)
        if td is None or dw(td)!=TIVFT: continue
        n=tdname(td)
        if not n: continue
        cols.append((c,td,n,dw(c+4),dw(c+8),dw(c+0x10),dw(c+0x14)))
print('total COLs found:',len(cols))
byname=collections.defaultdict(list)
for c,td,n,off,cd,chd,pself in cols: byname[n].append(c)
print('distinct names with COL:',len(byname))
print('COLs per name histogram:',dict(sorted(collections.Counter(len(v) for v in byname.values()).items())))

d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
sym=[(k,c) for k,c in cl.items() if c.get('vtable_va')]
stat=collections.Counter(); bad=[]
for k,c in sym:
    vt=int(c['vtable_va'],16); col=int(c['col_va'],16)
    lst=sorted(byname.get(k,[]))
    if not lst: stat['no_col_found']+=1; continue
    lo,hi=lst[0],lst[-1]
    pick=('min' if col==lo else 'max' if col==hi else 'mid')
    match=('vt-4' if col==dw(vt-4) else 'not-vt-4')
    stat[(pick,match,len(lst))]+=1
    if col!=dw(vt-4) and len(bad)<6: bad.append((k,hex(vt),hex(col),[hex(x) for x in lst]))
for k2,v in sorted(stat.items(),key=lambda x:str(x[0])): print('  ',k2,v)
print('\nsample bad:',bad)
# does the generator instead pick the COL with the LOWEST address overall? recheck ties
ties=sum(1 for k,c in sym if len(byname.get(k,[]))>1 and int(c['col_va'],16)==min(byname[k]))
print('\ncol_va == min addr COL:',ties,'of classes with >=2 COLs:',sum(1 for k,c in sym if len(byname.get(k,[]))>1))
print('col_va == [vt-4]:',sum(1 for k,c in sym if int(c['col_va'],16)==dw(int(c['vtable_va'],16)-4)),'of',len(sym))
