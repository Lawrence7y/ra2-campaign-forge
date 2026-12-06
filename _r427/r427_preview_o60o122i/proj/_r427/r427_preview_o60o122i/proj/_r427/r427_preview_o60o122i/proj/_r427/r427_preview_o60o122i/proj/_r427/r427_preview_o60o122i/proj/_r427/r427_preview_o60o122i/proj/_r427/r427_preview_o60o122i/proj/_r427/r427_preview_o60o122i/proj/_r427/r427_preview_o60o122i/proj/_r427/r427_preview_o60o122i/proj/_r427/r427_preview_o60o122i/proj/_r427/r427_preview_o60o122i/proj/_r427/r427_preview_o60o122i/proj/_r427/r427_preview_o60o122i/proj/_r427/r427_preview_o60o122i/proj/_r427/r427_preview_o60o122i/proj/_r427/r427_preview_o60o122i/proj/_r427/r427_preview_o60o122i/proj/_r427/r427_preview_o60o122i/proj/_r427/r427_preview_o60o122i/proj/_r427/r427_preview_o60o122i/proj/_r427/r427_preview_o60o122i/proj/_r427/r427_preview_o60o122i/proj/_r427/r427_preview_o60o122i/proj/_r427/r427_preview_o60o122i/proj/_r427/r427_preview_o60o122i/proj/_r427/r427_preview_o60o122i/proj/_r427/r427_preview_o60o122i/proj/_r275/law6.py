# R275 LAW-A general form: for every store, disp - COL.offset is CONSTANT within an install group.
# That constant is the enclosing object's base offset for that family's subobject.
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
        if n: cols[c]=dict(name=core(n),off=dw(c+4))
vt={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in cols: vt[va]=p
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
ins=[]
CH=64*1024
for off in range(0,len(code),CH):
    for t in md.disasm_lite(code[off:off+CH],0x401000+off): ins.append(t)
imms={'0x%x'%v:v for v in vt}
pat=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
def bias_of(i,reg):
    for k in range(1,11):
        if i-k<0: return ('<none>',0)
        a2,s2,mn2,op2=ins[i-k]
        if mn2=='lea' and op2.startswith(reg+', '):
            m=re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$',op2.split(', ')[1])
            if m and m.group(1)!=reg: return (m.group(1),int(m.group(2),16) if m.group(2) else 0)
        if mn2 in ('add','sub') and op2.startswith(reg+', '):
            try: imm=int(op2.split(', ')[1],16)
            except: return ('<opaque>',0)
            return ('<opaque>',imm if mn2=='add' else -imm)
        if mn2=='mov' and op2.startswith(reg+','): return ('<opaque>',0)
    return ('<none>',0)
groups=collections.defaultdict(list)
for i,(a,sz,mn,op) in enumerate(ins):
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=pat.match(pp[0])
    if not m: continue
    reg=m.group(1)
    if reg=='esp': continue
    disp=int(m.group(2),16) if m.group(2) else 0
    groups[(a>>12,reg,cols[vt[v]]['name'])].append((a,disp,cols[vt[v]]['off'],cols[vt[v]]['name'],v))
ok=bad=0; bads=[]
for k,g in groups.items():
    if len(g)<2: continue
    deltas=set(d-o for a,d,o,n,v in g)
    if len(deltas)==1: ok+=1
    else: bad+=1; bads.append((hex(k[0]<<12),k[1],sorted(deltas),[(a,d,o,n) for a,d,o,n,v in g][:6]))
print('groups (page,base-reg) with >=2 vtable stores:',ok+bad,' single-delta:',ok,' multi-delta:',bad)
for b in bads[:8]: print('   ',b)
print()

print()
print('KEY = (page, base register, family)')
famsize=collections.defaultdict(set)
for v,p in vt.items(): famsize[core(cols[p]['name'])].add(v)
tot=ok=bad=0; bads=[]; deltas=collections.Counter()
for k,g in groups.items():
    if len(g)<2: continue
    tot+=1
    ds=set(d-o for a,d,o,n,v in g)
    if len(ds)==1: ok+=1; deltas[list(ds)[0]]+=1
    else: bad+=1; bads.append((hex(k[0]<<12),k[1],k[2],sorted(ds),[(a,d,o) for a,d,o,n,v in g][:5]))
print('(page,reg,family) groups with >=2 stores:',tot,' single-delta:',ok,' multi-delta:',bad)
for b in bads[:8]: print('   ',b)
print('delta histogram:',dict(sorted(deltas.items())))
# restrict to multi-vtable families (law domain)
tot2=ok2=bad2=0; b2=[]
for k,g in groups.items():
    if len(g)<2: continue
    if len(famsize[k[2]])<2: continue
    tot2+=1
    ds=set(d-o for a,d,o,n,v in g)
    if len(ds)==1: ok2+=1
    else: bad2+=1; b2.append((hex(k[0]<<12),k[1],k[2],sorted(ds),[(a,d,o) for a,d,o,n,v in g][:5]))
print()
print('DOMAIN = multi-vtable families only: groups',tot2,' single-delta',ok2,' multi-delta',bad2)
for b in b2[:8]: print('   ',b)
