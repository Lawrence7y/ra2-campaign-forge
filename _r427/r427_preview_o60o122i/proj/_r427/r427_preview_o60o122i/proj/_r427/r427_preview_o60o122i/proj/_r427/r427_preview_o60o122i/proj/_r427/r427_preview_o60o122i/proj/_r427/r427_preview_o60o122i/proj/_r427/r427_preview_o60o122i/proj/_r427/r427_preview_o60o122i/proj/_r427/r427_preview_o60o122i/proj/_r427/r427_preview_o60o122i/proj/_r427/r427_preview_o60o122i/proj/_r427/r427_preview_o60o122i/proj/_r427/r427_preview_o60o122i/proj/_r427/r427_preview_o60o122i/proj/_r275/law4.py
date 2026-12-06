# R275 LAW-A restricted to multi-COL families (the law's real domain): expect 0 violations.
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
fam=collections.defaultdict(set)
for v,p in vt.items(): fam[cols[p]['name']].add(v)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
ins=[]
CH=64*1024
for off in range(0,len(code),CH):
    for t in md.disasm_lite(code[off:off+CH],0x401000+off): ins.append(t)
imms={'0x%x'%v:v for v in vt}
pat=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
stores=[]
for i,(a,sz,mn,op) in enumerate(ins):
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=pat.match(pp[0])
    if not m: continue
    stores.append((i,a,m.group(1),int(m.group(2),16) if m.group(2) else 0,v))
print('stores',len(stores))
def bias_of(i,reg):
    for k in range(1,11):
        if i-k<0: return None
        a2,s2,mn2,op2=ins[i-k]
        if mn2=='lea' and op2.startswith(reg+', '):
            m=re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$',op2.split(', ')[1])
            if m and m.group(1)!=reg: return (m.group(1),int(m.group(2),16) if m.group(2) else 0)
        if mn2 in ('add','sub') and op2.startswith(reg+', '):
            try: imm=int(op2.split(', ')[1],16)
            except: return None
            return ('<opaque>',imm if mn2=='add' else -imm)
        if mn2=='mov' and op2.startswith(reg+','): return ('<opaque>',0)
    return None
byfam=collections.defaultdict(list)
for s in stores:
    if s[2]!='esp': byfam[cols[vt[s[4]]]['name']].append(s)
grp_ok=grp_bad=0; bad=[]
for famname,sl in byfam.items():
    if len(fam[famname])<2: continue     # LAW domain: multi-COL families only
    sl.sort(); i=0
    while i<len(sl):
        g=[sl[i]]; j=i+1
        while j<len(sl) and sl[j][0]-g[-1][0]<=16: g.append(sl[j]); j+=1
        if len(g)>=2:
            good=False
            for cand in set(x[2] for x in g):
                ok=tot=0
                for (ii,a,reg,disp,v) in g:
                    eff=disp
                    if reg!=cand:
                        b=bias_of(ii,reg)
                        if b is None or b[0]!=cand: continue
                        eff=disp+b[1]
                    tot+=1; ok+= (eff==cols[vt[v]]['off'])
                if tot and ok==tot: good=True; break
            if good: grp_ok+=1
            else:
                grp_bad+=1; bad.append((famname,[(hex(a),r,d,cols[vt[v]]['off']) for ii,a,r,d,v in g]))
        i=j if j>i+1 else i+1
print('multi-COL-family install groups:',grp_ok+grp_bad,' fully law-satisfying:',grp_ok,' violating:',grp_bad)
for b in bad[:5]: print('   ',b)
