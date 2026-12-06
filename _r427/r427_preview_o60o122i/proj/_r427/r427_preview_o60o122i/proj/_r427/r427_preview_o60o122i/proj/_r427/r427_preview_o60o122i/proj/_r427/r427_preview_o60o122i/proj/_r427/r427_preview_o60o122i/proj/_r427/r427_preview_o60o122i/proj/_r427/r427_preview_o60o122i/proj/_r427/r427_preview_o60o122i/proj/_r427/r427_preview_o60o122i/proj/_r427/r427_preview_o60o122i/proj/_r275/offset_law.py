# R275 KEY: is COL[+4] (offset field) equal to the object-slot displacement used when the ctor installs that vtable?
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
        if n: cols[c]=(n,dw(c+4))
vt={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in cols: vt[va]=(p,cols[p][0],cols[p][1])   # (col, name, offset)
print('vtables',len(vt))
imms={'0x%x'%v:v for v in vt}
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
stores=[]   # (site, vtable, base_reg, disp)
pat=re.compile(r'^(dword|word|byte) ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
CH=64*1024
for off in range(0,len(code),CH):
    for (a,sz,mn,op) in md.disasm_lite(code[off:off+CH],0x401000+off):
        if mn!='mov' or ', ' not in op: continue
        parts=op.split(', ')
        if len(parts)!=2: continue
        v=imms.get(parts[1])
        if v is None: continue
        m=pat.match(parts[0])
        if not m or m.group(1)!='dword': continue
        disp=int(m.group(3),16) if m.group(3) else 0
        stores.append((a,v,m.group(2),disp))
print('dword-ptr store sites landing a vtable:',len(stores))
agree=0; disagree=[]; byclass=collections.defaultdict(set)
for a,v,reg,disp in stores:
    col,name,off=vt[v]
    byclass[(core(name),v)].add(disp)
    if disp==off: agree+=1
    else: disagree.append((a,v,name,off,disp))
print('disp == COL offset field:',agree,'/',len(stores))
print('disagree n=',len(disagree),' sample',[(hex(x[0]),hex(x[1]),x[2],x[3],x[4]) for x in disagree[:8]])
print('\ndisagree by (class,vtable):')
dc=collections.Counter((x[2],x[3],x[4]) for x in disagree)
for k,n in dc.most_common(10): print('   ',k,n)
# per-vtable: is it ALWAYS installed at the same disp?
multi=[(v,s) for (c,v),s in byclass.items() if len(s)>1]
print('\nvtables installed at >1 distinct disp:',len(multi),multi[:5])
# reverse check: group by core name; are disps unique per family?
fam=collections.defaultdict(set)
for (c,v),s in byclass.items():
    for d in s: fam[c].add(d)
print('families with duplicate disps across different vtables:',
      sum(1 for c,s in fam.items() if len(s)!=len(set(byclass[(c,v)]) for v in byclass if False)) if False else 'n/a')
for c in list(fam)[:6]:
    items=[(hex(v),vt[v][2],sorted(byclass[(c,v)])) for (cc,v) in byclass if cc==c]
    print('   %-30s %s'%(c,items))
