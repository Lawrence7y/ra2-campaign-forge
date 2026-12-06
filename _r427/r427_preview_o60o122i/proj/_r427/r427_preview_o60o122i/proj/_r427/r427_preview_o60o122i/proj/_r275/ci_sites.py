# R275: one concrete ctor call chain: who installs a multi-COL class's vtables, and what order?
import json,struct,sys,collections
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
# pick BuildingClass (7 bases, 4 COLs) and CDFileClass (1 COL) as control
def sites_for(vtlist):
    imms={'0x%x'%v:v for v in vtlist}
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
    code=B[0x1000:0x1000+0x3df38d]
    out=[]
    CH=64*1024
    for off in range(0,len(code),CH):
        for (a,sz,mn,op) in md.disasm_lite(code[off:off+CH],0x401000+off):
            if mn=='(invalid)' or ',' not in op: continue
            if imms.get(op.split(', ')[-1]): out.append((a,mn,op))
    return out
for nm in ('BuildingClass','CDFileClass'):
    c=cl[nm]; vt=int(c['vtable_va'],16)
    # find family by TD name
    print('==',nm,'primary vt',hex(vt),'col',c['col_va'])
    # enumerate family from raw: scan .rdata for vt where [vt-4] COL has same TD as class col
    col0=int(c['col_va'],16); td=dw(col0+0xc)
    fam=[]
    base,span=raw_span('.rdata')
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p is None: continue
        if dw(p)==0 and dw(p+0xc)==td: fam.append(va)
    print('   family vtables',[hex(x) for x in fam])
    s=sites_for(fam)
    print('   install sites:',len(s))
    for a,mn,op in s[:12]: print('     %08x  %s %s'%(a,mn,op))
