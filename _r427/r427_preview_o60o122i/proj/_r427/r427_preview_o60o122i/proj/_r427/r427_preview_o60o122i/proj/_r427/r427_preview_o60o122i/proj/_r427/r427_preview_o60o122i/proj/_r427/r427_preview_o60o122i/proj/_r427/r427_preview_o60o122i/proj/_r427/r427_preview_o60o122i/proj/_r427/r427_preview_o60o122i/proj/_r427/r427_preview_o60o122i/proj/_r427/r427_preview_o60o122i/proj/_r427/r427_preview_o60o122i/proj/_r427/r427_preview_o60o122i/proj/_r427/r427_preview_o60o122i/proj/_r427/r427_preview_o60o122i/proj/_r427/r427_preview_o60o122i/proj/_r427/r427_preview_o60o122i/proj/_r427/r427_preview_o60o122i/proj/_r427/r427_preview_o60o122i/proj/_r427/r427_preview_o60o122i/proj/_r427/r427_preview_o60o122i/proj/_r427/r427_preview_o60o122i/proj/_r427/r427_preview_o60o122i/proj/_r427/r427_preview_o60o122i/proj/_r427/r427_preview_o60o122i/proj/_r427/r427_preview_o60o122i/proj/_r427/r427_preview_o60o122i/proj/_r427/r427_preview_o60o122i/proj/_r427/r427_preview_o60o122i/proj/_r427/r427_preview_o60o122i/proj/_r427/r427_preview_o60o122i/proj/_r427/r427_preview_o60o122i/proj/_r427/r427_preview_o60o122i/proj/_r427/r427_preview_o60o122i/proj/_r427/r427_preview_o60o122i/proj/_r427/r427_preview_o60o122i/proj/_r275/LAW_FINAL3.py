# -*- coding: utf-8 -*-
"""R275 LAW-A closed form. Key idea: every vtable install store is  mov [B + d], VT
where B is either the object base register or a register derived from it by lea/mov.
Resolve B to (root register, accumulated bias) and require  d + bias == COL(VT).offset.
Group key = (page, root register, family)."""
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
REGS=('eax','ebx','ecx','edx','esi','edi','ebp')
def resolve(i,reg):
    """return (root_reg, bias) or None"""
    bias=0; cur=reg; seen=0
    for k in range(1,15):
        j=i-k
        if j<0: return None
        a2,s2,m2,o2=ins[j]
        if not o2.startswith(cur+',') and not o2.startswith(cur+' '): continue
        if m2=='lea' and o2.startswith(cur+', '):
            src=o2.split(', ')[1]
            mm=re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$',src)
            if mm:
                bias+=(int(mm.group(2),16) if mm.group(2) else 0)
                if mm.group(1)==cur: return (cur,bias)
                cur=mm.group(1); seen+=1; continue
            return (cur,bias)
        if m2 in ('add','sub') and o2.startswith(cur+', '):
            try: imm=int(o2.split(', ')[1],16)
            except ValueError: return None
            bias+= imm if m2=='add' else -imm
            continue
        mm=re.match(r'^([a-z0-9]+), ([a-z0-9]+)$',o2)
        if m2=='mov' and mm and mm.group(1)==cur and mm.group(2) in REGS:
            cur=mm.group(2); seen+=1; continue
        if m2=='mov' and o2.startswith(cur+','): return (cur,bias)
    return (cur,bias) if (seen or bias) else None
res=[]
for (i,a,reg,disp,v) in stores:
    if reg=='esp': continue
    t=resolve(i,reg)
    root,bias=(reg,0) if t is None else t
    res.append((i,a,root,bias,disp,v))
GRP=collections.defaultdict(list)
for r in res: GRP[(r[1]>>12,r[2],COLS[VTS[r[5]]]['name'])].append(r)
tot=ok=0; viol=[]
for k,g in GRP.items():
    if len(g)<2: continue
    if len(FAM[k[2]])<2: continue
    tot+=1
    ds=set(r[4]+r[3]-COLS[VTS[r[5]]]['off'] for r in g)
    if len(ds)==1: ok+=1
    else: viol.append((k,[(hex(r[1]),r[2],r[3],r[4],COLS[VTS[r[5]]]['off']) for r in g]))
print('LAW-A (root-register resolved): domain = multi-COL families, groups %d'%tot)
print('  satisfied: %d    violated: %d'%(ok,len(viol)))
for v in viol[:6]: print('   VIOL',v)
# also state the strong form: all four members of a family present in one group, disp == offset exactly
strict=0; strictbad=[]
for k,g in GRP.items():
    if len(FAM[k[2]])<2: continue
    mem=set(r[5] for r in g)
    if mem!=set(FAM[k[2]]): continue
    strict+=1
    bad=[(hex(r[1]),COLS[VTS[r[5]]]['off'],r[4],r[3]) for r in g if r[4]+r[3]!=COLS[VTS[r[5]]]['off']]
    if bad: strictbad.append((k,bad))
print()
print('STRONG form: groups containing EVERY member vtable of a multi-COL family: %d'%strict)
print('  all members at disp+rootbias == COL offset: %d    violations: %d'%(strict-len(strictbad),len(strictbad)))
for s in strictbad[:6]: print('   ',s)
open('_r275/LAW_FINAL3_out.txt','w').write('groups %d ok %d viol %d\nstrong %d strongviol %d\n'%(tot,ok,len(viol),strict,len(strictbad)))
