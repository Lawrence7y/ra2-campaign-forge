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
def is_col(c):
    if c is None: return None
    td=dw(c+0xc)
    return td if (td is not None and dw(td)==TIVFT and tdname(td)) else None

census={}
for nm,base,vsz,raw,rsz in secs:
    if nm not in ('.rdata','.data'): continue
    for va in range(base,base+vsz-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        c=dw(va-4); td=is_col(c)
        if td: census[va]=(c,td,tdname(td))

d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
sym={int(c['vtable_va'],16):int(c['col_va'],16) for k,c in cl.items() if c.get('vtable_va')}

print('=== A. COL offset field histogram (COL+4) for symbols.json cols vs census cols ===')
offsym=collections.Counter(dw(c+4) for c in sym.values())
print('symbols.json col offset field:',dict(sorted(offsym.items(),key=lambda x:(x[0] is None,x[0]))))
censusoff=collections.Counter(dw(c+4) for c,_,_ in census.values())
print('census(1214) col offset field :',dict(sorted(censusoff.items(),key=lambda x:(x[0] is None,x[0]))))

print('\n=== B. split by main/secondary ===')
okc=[]; misc=[]
for vt,col in sym.items():
    (okc if dw(vt-4)==col else misc).append((vt,col))
print('OK  %d  offsets %s'%(len(okc),dict(collections.Counter(dw(c+4) for _,c in okc))))
print('MIS %d  col_va offsets %s'%(len(misc),dict(collections.Counter(dw(c+4) for _,c in misc))))
print('MIS %d  [vt-4] offsets %s'%(len(misc),dict(collections.Counter(dw(dw(vt-4)+4) for vt,_ in misc))))

print('\n=== C. per class family: is the OK vtable the highest-addressed of its family? ===')
fam=collections.defaultdict(list)
for vt,(c,td,n) in census.items(): fam[n].append(vt)
below=above=0; ex=[]
for vt,col in sym.items():
    n=census[vt][2]; s=sorted(fam[n])
    if vt==max(s): above+=1
    else:
        below+=1
        if len(ex)<5: ex.append((n,hex(vt),[hex(x) for x in s]))
print('symbols.json vtable is family-max: %d, not max: %d'%(above,below))
print('not-max examples:',ex)

print('\n=== D. does any .text imm32 reference the 260 census-only (secondary) vtables? ===')
TEXT_VA=0x401000;TEXT_RAW=0x1000;TEXT_LEN=0x3df38d
code=b[TEXT_RAW:TEXT_RAW+TEXT_LEN]
targets=set(census)-set(sym)
print('secondary count',len(targets))
hits=collections.Counter()
for i in range(0,len(code)-3):
    v=struct.unpack_from('<I',code,i)[0]
    if v in targets: hits[v]+=1
print('secondary vtables referenced by imm32 in .text:',len(hits),'total sites',sum(hits.values()))
print('sample',[(hex(v),hits[v],census[v][2]) for v in list(hits)[:6]])
# control: how many of the 954 main are referenced (already 954/954)
mainset=set(sym); mh=set()
for i in range(0,len(code)-3):
    v=struct.unpack_from('<I',code,i)[0]
    if v in mainset: mh.add(v)
print('control: main vtables referenced:',len(mh),'/',len(mainset))
