# -*- coding: utf-8 -*-
"""R275 LAW-A FINAL with lea-base tracking: group key drops base register; instead we require
that within a group, (store disp) - (COL offset) is identical for every member."""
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
# group by family only, within a 40-insn window
byfam=collections.defaultdict(list)
for s in stores:
    if s[2]=='esp': continue
    byfam[COLS[VTS[s[4]]]['name']].append(s)
tot=ok=0; viol=[]
for famn,sl in byfam.items():
    if len(FAM[famn])<2: continue
    sl.sort(); i=0
    while i<len(sl):
        g=[sl[i]]; j=i+1
        while j<len(sl) and sl[j][0]-g[-1][0]<=40: g.append(sl[j]); j+=1
        members=set(x[4] for x in g)
        if len(members)>=2:
            tot+=1
            ds=set(x[3]-COLS[VTS[x[4]]]['off'] for x in g)
            if len(ds)==1: ok+=1
            else: viol.append((famn,[(hex(x[1]),x[2],x[3],COLS[VTS[x[4]]]['off']) for x in g]))
        i=j if j>i+1 else i+1
print('LAW-A final: family install groups covering >=2 distinct member vtables (40-insn window): %d'%tot)
print('  fully consistent (disp - COL.offset identical for every member): %d'%ok)
print('  violations: %d'%len(viol))
for v in viol[:8]: print('   ',v)
open('_r275/LAW_FINAL2_out.txt','w').write('groups %d ok %d viol %d\n'%(tot,ok,len(viol))+'\n'.join(str(v) for v in viol)+'\n')
