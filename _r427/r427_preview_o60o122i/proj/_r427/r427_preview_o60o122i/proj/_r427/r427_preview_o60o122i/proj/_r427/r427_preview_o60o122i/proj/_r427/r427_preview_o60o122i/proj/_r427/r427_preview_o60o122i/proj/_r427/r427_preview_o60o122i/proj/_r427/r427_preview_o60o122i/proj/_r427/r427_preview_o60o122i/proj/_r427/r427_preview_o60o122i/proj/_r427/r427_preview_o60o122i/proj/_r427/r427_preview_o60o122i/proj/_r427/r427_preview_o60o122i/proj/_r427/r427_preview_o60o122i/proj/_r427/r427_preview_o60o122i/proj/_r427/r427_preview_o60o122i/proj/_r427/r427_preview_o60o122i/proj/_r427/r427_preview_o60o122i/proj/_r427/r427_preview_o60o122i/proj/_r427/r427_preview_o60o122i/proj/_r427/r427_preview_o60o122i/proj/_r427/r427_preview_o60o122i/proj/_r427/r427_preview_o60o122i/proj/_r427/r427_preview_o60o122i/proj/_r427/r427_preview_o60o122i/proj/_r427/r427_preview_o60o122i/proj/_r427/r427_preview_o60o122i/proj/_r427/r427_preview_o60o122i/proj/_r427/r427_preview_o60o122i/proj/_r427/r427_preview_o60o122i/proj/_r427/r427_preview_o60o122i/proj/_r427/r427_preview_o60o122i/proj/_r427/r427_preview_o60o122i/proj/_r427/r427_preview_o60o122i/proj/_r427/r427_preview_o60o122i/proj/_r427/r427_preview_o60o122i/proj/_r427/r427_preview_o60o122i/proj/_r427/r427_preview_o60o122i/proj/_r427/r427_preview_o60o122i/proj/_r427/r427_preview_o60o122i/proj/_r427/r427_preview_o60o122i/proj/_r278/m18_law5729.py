# R278: does the authoritative 5729 store set (adding the 5 negative-displacement sites)
# change R276's displacement law verdict on multi-COL families?
import json,re,collections,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress
code=B[s.PointerToRawData:s.PointerToRawData+s.Misc_VirtualSize]
COLS={}
nr=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if int.from_bytes(B[o:o+4],'little')!=TIVFT or not nr.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        n=tdname(dw(c+0xc))
        if n: COLS[c]=(n,dw(c+4))
VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in COLS: VTS[va]=p
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLNAME={c:core(v[0]) for c,v in COLS.items()}
vtpercol=collections.Counter(VTS.values())
colspername=collections.defaultdict(set)
for c in COLS: colspername[COLNAME[c]].add(c)
famsize=collections.Counter(COLNAME[p] for p in VTS.values())
multi={c for c in COLS if len(colspername[COLNAME[c]])>=2}
print('families(name)=%d ; multi-COL classes=%d ; vtable-family histogram=%s'%(
    len(colspername),len(multi),dict(sorted(collections.Counter(len(s) for s in colspername.values()).items()))))
print('COLs=%d vtables=%d vtable-families=%d multi-vtable families=%d'%(len(COLS),len(VTS),len(famsize),len(multi)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
imms={'0x%x'%v:v for v in VTS}
PAT=re.compile(r'^dword ptr \[(\w+)(?: ([+-]) (\w+))?\]$')
stores=[]
ins=[]
for off in range(0,len(code),64*1024):
    for t in md.disasm_lite(code[off:off+64*1024],TVA+off): ins.append(t)
print('insns=%d'%len(ins))
for i,(a,sz,mn,op) in enumerate(ins):
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=PAT.match(pp[0])
    if not m: continue
    base_r=m.group(1); sign=m.group(2); disp=m.group(3)
    try: d=int(disp,16) if disp and disp.startswith('0x') else (int(disp) if disp else 0)
    except: continue
    if sign=='-': d=-d
    stores.append((i,a,base_r,d,v))
print('stores under authoritative parse (base + signed disp): %d ; esp-base %d'%(
    len(stores),sum(1 for s in stores if s[2]=='esp')))
def bias_of(i,reg):
    for k in range(1,11):
        if i-k<0: return None
        a2,s2,m2,o2=ins[i-k]
        if m2=='lea' and o2.startswith(reg+', '):
            mm=re.match(r'^\[(\w+)(?: \+ (\w+))?\]$',o2.split(', ')[1])
            if mm and mm.group(1)!=reg:
                dv=mm.group(2); b=int(dv,16) if dv and dv.startswith('0x') else (int(dv) if dv else 0)
                return (mm.group(1),b)
        if m2 in ('add','sub') and o2.startswith(reg+', '):
            try: imm=int(o2.split(', ')[1],16)
            except: return None
            return ('<opaque>',imm if m2=='add' else -imm)
        if m2=='mov' and o2.startswith(reg+','): return ('<opaque>',0)
    return None
# group by (page, root reg, COL) as R276 did
G=collections.defaultdict(list)
for i,a,br,d,v in stores:
    if br=='esp': continue
    p=VTS[v]
    if p not in multi: continue   # p is a COL here
    bi=bias_of(i,br)
    root,bo=(br,0) if bi is None else bi
    G[(a>>12,root,p)].append((a,br,d,bo,v))
ok=bad=0; badlist=[]
for k,lst in G.items():
    if len(lst)<2: continue
    off=COLS[k[2]][1]
    for a,br,d,bo,v in lst:
        if d+bo==off: ok+=1
        else: bad+=1; badlist.append((hex(a),br,d,bo,hex(off),COLS[k[2]][0]))
print('multi-COL root-reg groups=%d sites: EQUAL=%d VIOLATION=%d'%(sum(1 for k,l in G.items() if len(l)>=2),ok,bad))
for x in badlist[:8]: print('   viol',x)
# are the 5 new sites in multi-COL families?
NEW={0x4a8648,0x4a864f,0x4a8660,0x4a86ab,0x656a41}
print('the 5 negative-disp sites membership:')
for i,a,br,d,v in stores:
    if a in NEW:
        p=VTS[v]; print('   %08x base=%s disp=%d col=%s multi=%s famsize=%d'%(a,br,d,COLS[p][0],p in multi,famsize[p]))
