# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)

def rtti(vt):
    col=P.dw(vt-4); res={'col':hex(col) if col else None,'colsec':P.where(col)}
    if col and P.where(col): 
        res['colsig']=hex(P.dw(col))
        td=P.dw(col+0xc); res['td']=hex(td) if td else None
        if td and P.where(td):
            np_=P.dw(td+0xc); res['tdnameptr']=hex(np_) if np_ else None
            if np_: res['tdname']=P.cstr(np_,120)
            res['chd']=hex(P.dw(td+0x14)) if P.dw(td+0x14) else None
            npd=P.dw(td+0x10); res['td2']=hex(npd) if npd else None
    return res
for vt in (0x7e4db8,0x7e4dd8):
    print('=== VT',hex(vt),P.where(vt),rtti(vt))

def body(va,lim=400):
    ins=[];cur=va;end=va+lim
    while cur<end and len(ins)<300:
        g=list(md.disasm(P.RAW[P.r2o(cur):P.r2o(cur)+16],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic=='ret': break
    return ins
def dump(va,label=''):
    ins=body(va)
    rets=[i for i in ins if i.mnemonic=='ret']
    print('--- %s %x: n=%d bytes=%d ret=%s'%(label,va,len(ins),(ins[-1].address+ins[-1].size-va) if ins else 0,[ (hex(i.address),i.op_str) for i in rets]))
    for i in ins:
        print('   %08x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
for va,lb in [(0x512ae0,'slot0 t1'),(0x512b30,'slot0 t2'),(0x512b80,'slot0 t3'),(0x512c40,'slot1 t1'),(0x512c80,'slot2 t1'),(0x5128f0,'slot6 t1'),(0x512950,'slot6 t2'),(0x5129e0,'slot6 t3'),(0x512e20,'slot8 t3')]:
    dump(va,lb)
