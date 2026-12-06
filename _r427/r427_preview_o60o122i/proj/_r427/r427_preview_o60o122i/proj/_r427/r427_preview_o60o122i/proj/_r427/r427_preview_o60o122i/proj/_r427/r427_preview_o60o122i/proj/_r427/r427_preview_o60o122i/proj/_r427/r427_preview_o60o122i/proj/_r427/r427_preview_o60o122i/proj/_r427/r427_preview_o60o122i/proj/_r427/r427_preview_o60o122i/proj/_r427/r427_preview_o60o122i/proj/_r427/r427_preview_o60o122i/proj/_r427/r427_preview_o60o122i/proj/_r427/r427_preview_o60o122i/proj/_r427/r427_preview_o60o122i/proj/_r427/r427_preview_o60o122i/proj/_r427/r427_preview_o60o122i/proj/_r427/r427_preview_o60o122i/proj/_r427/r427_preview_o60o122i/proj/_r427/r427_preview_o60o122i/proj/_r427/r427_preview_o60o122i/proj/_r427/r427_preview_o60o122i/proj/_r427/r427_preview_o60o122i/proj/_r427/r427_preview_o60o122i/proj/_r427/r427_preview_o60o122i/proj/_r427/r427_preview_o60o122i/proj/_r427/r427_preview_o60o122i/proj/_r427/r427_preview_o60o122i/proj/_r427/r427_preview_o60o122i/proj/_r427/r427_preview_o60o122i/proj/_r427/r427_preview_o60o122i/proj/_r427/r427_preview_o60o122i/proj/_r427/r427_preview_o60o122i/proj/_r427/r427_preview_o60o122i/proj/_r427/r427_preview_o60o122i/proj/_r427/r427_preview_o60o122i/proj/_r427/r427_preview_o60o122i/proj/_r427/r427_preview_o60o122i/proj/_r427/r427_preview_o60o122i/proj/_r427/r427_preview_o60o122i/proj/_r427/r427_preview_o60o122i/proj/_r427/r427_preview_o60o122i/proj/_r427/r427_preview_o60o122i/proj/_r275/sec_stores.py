# R275: where do the 260 secondary vtables get installed? (multi-inheritance subobject slots)
import json,struct,collections,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import re
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
cols={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: cols[c]=(n,dw(c+4))
vts={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in cols: vts[va]=(p,cols[p][0],cols[p][1])
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
primary=set(int(c['vtable_va'],16) for k,c in cl.items() if c.get('vtable_va'))
secondary=sorted(set(vts)-primary)
print('primary',len(primary),'secondary',len(secondary))
# offset field distribution of secondary vtables' COLs
print('secondary COL offset-field histogram:',dict(sorted(collections.Counter(vts[v][2] for v in secondary).items())))
print('primary   COL offset-field histogram:',dict(sorted(collections.Counter(vts[v][2] for v in primary).items())))
imms={'0x%x'%v:v for v in secondary}
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
sites=[]
CH=64*1024
for off in range(0,len(code),CH):
    for (a,sz,mn,op) in md.disasm_lite(code[off:off+CH],0x401000+off):
        if mn=='(invalid)' or ',' not in op: continue
        t=op.split(', ')[-1]
        v=imms.get(t)
        if v is None: continue
        sites.append((a,v,op.split(', ')[0],mn,op))
print('secondary-store sites:',len(sites))
k=collections.Counter((s[3],s[2]) for s in sites)
for kk,n in sorted(k.items(),key=lambda x:-x[1])[:14]: print('   %-6s %-22s %d'%(kk[0],kk[1],n))
print('distinct secondary vtables installed:',len(set(s[1] for s in sites)))
# displacement histogram of mem destinations
import re as _re
disp=collections.Counter()
for a,v,dst,mn,op in sites:
    m=_re.search(r'\[(\w+)(?: \+ (0x[0-9a-f]+))?\]',dst)
    if m: disp[(m.group(1),m.group(2))]+=1
print('base+disp histogram:',dict(sorted(disp.items(),key=lambda x:-x[1])[:10]))
with open('_r275/sec_store_sites.txt','w') as f:
    for a,v,dst,mn,op in sorted(sites):
        f.write('%08x\t%08x\t%s\t%s\t%s\n'%(a,v,vts[v][1],vts[v][2],op))
# control: same sweep for primary
imms2={'0x%x'%v:v for v in primary}
ps=0; pset=set()
for off in range(0,len(code),CH):
    for (a,sz,mn,op) in md.disasm_lite(code[off:off+CH],0x401000+off):
        if mn=='(invalid)' or ',' not in op: continue
        if imms2.get(op.split(', ')[-1]): ps+=1; pset.add(op.split(', ')[-1])
print('control primary-store sites:',ps,'distinct',len(pset))
