# R275 KEY: for every multi-COL family, do the ctor stores place each vtable at disp == COL[+4]?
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
        if p in cols: vt[va]=(p,core(cols[p][0]),cols[p][1])
fam=collections.defaultdict(list)
for v,(p,n,off) in vt.items(): fam[n].append(v)
multi={n:sorted(vs) for n,vs in fam.items() if len(vs)>1}
print('multi-vtable families',len(multi),' total vtables in them',sum(len(v) for v in multi.values()))
imms={'0x%x'%v:v for v in vt}
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
pat=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
stores=collections.defaultdict(list)  # vt -> list of (site,reg,disp)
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
# For each multi family, find sites where all/most members are stored consecutively to same base reg
ok_fam=0; checked=0; detail=[]
for n,vs in multi.items():
    # find a group: same site window of 16 stores, same base reg
    ev=[]
    for v in vs:
        for (a,reg,disp) in stores[v]: ev.append((a,v,reg,disp))
    ev.sort()
    best=None
    for i in range(len(ev)):
        base_reg=ev[i][2]; win=[e for e in ev[i:i+12] if e[2]==base_reg]
        got={}
        for a,v,reg,disp in win: got[v]=disp
        if len(got)>=(len(vs) if n!='.' else 1) and (best is None or len(got)>len(best[0])):
            best=(got,base_reg,ev[i][0])
    if not best: continue
    got,reg,site=best
    if len(got)<len(vs): 
        continue
    checked+=1
    bad=[(hex(v),vt[v][2],got[v]) for v in got if got[v]!=vt[v][2]]
    if bad: detail.append((n,[(hex(v),vt[v][2],got[v]) for v in sorted(got)]))
    else: ok_fam+=1
print('multi families checked by a single-base-register store group:',checked,' law holds:',ok_fam)
print('violations:',len(detail))
for d in detail[:6]: print('   ',d[0],d[1])
# Show the canonical example
for n in ['BuildingClass','InfantryClass','AbstractClass']:
    vs=sorted(multi.get(n,[]))
    if not vs: continue
    print('\n',n)
    for v in vs:
        print('   vt=0x%06x COLoffset=%-4d stores(site,reg,disp)=%s'%(v,vt[v][2],[(hex(a),r,d) for a,r,d in stores[v][:4]]))
