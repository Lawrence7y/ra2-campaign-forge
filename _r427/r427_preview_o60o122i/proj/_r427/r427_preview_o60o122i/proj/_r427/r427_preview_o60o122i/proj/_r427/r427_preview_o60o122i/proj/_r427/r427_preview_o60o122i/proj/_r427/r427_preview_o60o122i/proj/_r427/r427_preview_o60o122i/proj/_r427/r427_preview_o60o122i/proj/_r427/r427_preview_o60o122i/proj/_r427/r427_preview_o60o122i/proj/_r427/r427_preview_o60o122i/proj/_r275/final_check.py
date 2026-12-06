# R275 FINAL: the pairing law and the multi-inheritance slot law, all from bytes.
import json,struct,re,collections,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
cols={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: cols[c]=dict(name=core(n),off=dw(c+4),cd=dw(c+8),td=td,chd=dw(c+0x10),sig=dw(c))
vt={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in cols: vt[va]=p
print('### F1 census: COLs=%d vtables=%d names=%d'%(len(cols),len(vt),len(set(c['name'] for c in cols.values()))))
fam=collections.defaultdict(list)
for v,p in vt.items(): fam[cols[p]['name']].append(v)
for n in fam: fam[n].sort()
print('### F2 family sizes:',dict(sorted(collections.Counter(len(v) for v in fam.values()).items())))

print('\n### F3 LAW-A: within a family, COL offset field is strictly decreasing as vtable address increases, ending at 0')
badA=[]
for n,vs in fam.items():
    offs=[cols[vt[v]]['off'] for v in vs]
    if offs!=list(reversed(sorted(offs))) or offs[-1]!=0: badA.append((n,[hex(v) for v in vs],offs))
print('families violating LAW-A:',len(badA),'of',len(fam),badA[:4])

print('\n### F4 LAW-B: symbols.json col_va equals the family-min-address COL (never the [vt-4] partner when family>1)')
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
S=[(k,c) for k,c in cl.items() if c.get('vtable_va')]
stat=collections.Counter(); ex=[]
for k,c in S:
    v=vtc=int(c['vtable_va'],16); col=int(c['col_va'],16)
    vs=fam[k]
    mincol=min(cols.keys() & set())if False else None
    famcols=sorted(x for x,p in vt.items() if cols[p]['name']==k)
    famcoladdrs=sorted(p for x,p in vt.items() if cols[p]['name']==k)
    stat['col_is_family_min_coladdr' if col==famcoladdrs[0] else 'col_not_min']+=1
    stat['vt_is_family_max' if v==vs[-1] else 'vt_not_max']+=1
    stat['col==vt_minus4' if dw(v-4)==col else 'col!=vt_minus4']+=1
    if len(ex)<4 and col!=dw(v-4): ex.append((k,hex(v),hex(col),hex(dw(v-4))))
for k in sorted(stat): print('   %-30s %d'%(k,stat[k]))
print('   examples (class, vt, col_va, [vt-4]):',ex)

print('\n### F5 the 12 VT_not_max classes')
ntm=[(k,hex(int(c['vtable_va'],16)),[hex(x) for x in fam[k]]) for k,c in S if int(c['vtable_va'],16)!=fam[k][-1]]
for r in ntm: print('   ',r)

print('\n### F6 ctor store slots: do the 4 member vtables land at disp 0/4/8/0xc?')
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
pat=re.compile(r'^dword ptr \[(?:(\w+)(?: \+ (0x[0-9a-f]+))?)\]$')
imms={}
for v in vt: imms['0x%x'%v]=v
stores=collections.defaultdict(list)
CH=64*1024
for off in range(0,len(code),CH):
    for (a,sz,mn,op) in md.disasm_lite(code[off:off+CH],0x401000+off):
        if mn!='mov' or ', ' not in op: continue
        pp=op.split(', ')
        if len(pp)!=2: continue
        v=imms.get(pp[1])
        if v is None: continue
        m=pat.match(pp[0])
        if not m: continue
        stores[v].append((a,m.group(1),int(m.group(2),16) if m.group(2) else 0))
print('   total dword-ptr stores of a vtable:',sum(len(v) for v in stores.values()))
lawok=lawbad=0; lb=[]
for v,sl in stores.items():
    off_field=cols[vt[v]]['off']
    if any(d==off_field for a,r,d in sl): lawok+=1
    else: lawbad+=1; lb.append((hex(v),cols[vt[v]]['name'],off_field,sorted(set(d for a,r,d in sl))[:6]))
print('   vtables with >=1 store at disp == COL offset field: %d / %d'%(lawok,lawok+lawbad))
print('   law violations sample:',lb[:5])

print('\n### F7 AbstractClass family ctor window (bytes)')
o=0x1000+(0x410180-0x401000)
for (a,sz,mn,op) in md.disasm_lite(B[o:o+120],0x410180):
    print('   %08x %-24s %s %s'%(a,B[o+a-0x410180:o+a-0x410180+sz].hex(' '),mn,op))
print('\n### F8 InfantryClass ctor window (bytes)')
o=0x1000+(0x517a9c-0x401000)
for (a,sz,mn,op) in md.disasm_lite(B[o:o+110],0x517a9c):
    print('   %08x %-24s %s %s'%(a,B[o+a-0x517a9c:o+a-0x517a9c+sz].hex(' '),mn,op))
