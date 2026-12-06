# -*- coding: utf-8 -*-
"""R275 LAW-A final: register displacement resolved through mov/lea/add/sub over a 12-insn window.
Domain: install groups (page, base-reg, family) with >=2 stores, family has >=2 COLs."""
import struct,re,collections,sys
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
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4))
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
FAM=collections.defaultdict(list)
for v,q in VTS.items(): FAM[COLS[q]['name']].append(v)
for k in FAM: FAM[k].sort()
code=B[0x1000:0x1000+0x3df38d]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
ins=[]
for off in range(0,len(code),64*1024):
    for t in md.disasm_lite(code[off:off+64*1024],0x401000+off): ins.append(t)
imms={'0x%x'%v:v for v in VTS}
PAT=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
stores=[]
for i,(a,sz,mn,op) in enumerate(ins):
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=PAT.match(pp[0])
    if not m: continue
    stores.append((i,a,m.group(1),int(m.group(2),16) if m.group(2) else 0,v))
ERRS=[];LOG=[]
def trace(i,reg):
    """return (base_symbol, total_bias) or None if untraceable"""
    bias=0; cur=reg; hops=0
    for k in range(1,13):
        j=i-k
        if j<0: return None
        a2,s2,m2,o2=ins[j]
        if not o2.startswith(cur): continue
        # mov reg, reg2  (reg copy)
        mm=re.match(r'^(?:[a-z]+ )?([a-z0-9]+), ([a-z0-9]+)$',o2)
        if m2=='mov' and mm and mm.group(1)==cur and mm.group(2) in ('eax','ebx','ecx','edx','esi','edi','ebp'):
            cur=mm.group(2); hops+=1; continue
        if m2=='lea' and o2.startswith(cur+', '):
            src=o2.split(', ')[1]
            mm2=re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$',src)
            if mm2:
                bias+=(int(mm2.group(2),16) if mm2.group(2) else 0)
                if mm2.group(1)==cur: return (cur,bias)   # lea reg,[reg+imm]
                cur=mm2.group(1); hops+=1; continue
            return (cur,bias)
        if m2 in ('add','sub') and o2.startswith(cur+', '):
            try: imm=int(o2.split(', ')[1],16)
            except ValueError: return None
            bias+= imm if m2=='add' else -imm
            continue
        if m2=='mov' and o2.startswith(cur+','): return (cur,bias)  # reg got clobbered
    return (cur,bias) if hops or bias else None
GRP=collections.defaultdict(list)
for s in stores:
    if s[2]=='esp': continue
    GRP[(s[1]>>12,s[2],COLS[VTS[s[4]]]['name'])].append(s)
tot=ok=0; viol=[]
for k,g in GRP.items():
    if len(g)<2: continue
    if len(FAM[k[2]])<2: continue
    tot+=1
    good=True; det=[]
    for (i,a,reg,disp,v) in g:
        t=trace(i,reg)
        bias=0 if t is None else t[1]
        eff=disp+bias
        off=COLS[VTS[v]]['off']
        det.append((hex(a),reg,disp,bias,eff,off))
        if eff!=off: good=False
    if good: ok+=1
    else: viol.append((k,det))
LOG.append('LAW-A domain=multi-COL families: groups %d  satisfied %d  violated %d'%(tot,ok,len(viol)))
for v in viol: LOG.append('  VIOL %s'%(v,))
print(LOG[0])
for l in LOG[1:12]: print(l)
# non-domain (single-COL families) for contrast
tot2=ok2=0
for k,g in GRP.items():
    if len(g)<2 or len(FAM[k[2]])>1: continue
    tot2+=1
    good=True
    for (i,a,reg,disp,v) in g:
        t=trace(i,reg); bias=0 if t is None else t[1]
        if disp+bias!=COLS[VTS[v]]['off']: good=False
    ok2+=good
print('contrast single-COL families (same criterion): groups %d satisfied %d (%d violated)'%(tot2,ok2,tot2-ok2))
open('_r275/LAW_FINAL_out.txt','w').write('\n'.join(LOG)+'\ncontrast single-COL: %d/%d\n'%(ok2,tot2))
