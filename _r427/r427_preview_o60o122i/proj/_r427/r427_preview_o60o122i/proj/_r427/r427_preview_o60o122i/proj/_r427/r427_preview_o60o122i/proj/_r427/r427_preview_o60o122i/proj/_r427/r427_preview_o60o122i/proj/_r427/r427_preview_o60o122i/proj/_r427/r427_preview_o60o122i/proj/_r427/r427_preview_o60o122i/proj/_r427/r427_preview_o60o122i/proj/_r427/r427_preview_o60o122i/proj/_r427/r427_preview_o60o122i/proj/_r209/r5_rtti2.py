# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rtti(addr):
    col=P.dw(addr-4)
    if col is None or P.r2o(col) is None: return None
    sig=P.dw(col); off=P.dw(col+4); cdo=P.dw(col+8); td=P.dw(col+0xc); chd=P.dw(col+0x10)
    nm=nb=None; base=[]
    if td and P.r2o(td):
        no=P.dw(td+0xc)
        if no and P.r2o(no): nm=P.cstr(no,200)
    if chd and P.r2o(chd):
        nb=P.dw(chd+8); cnt=P.dw(chd+0xc)
        for k in range(min(nb or 0,12)):
            b=P.dw(chd+0x10+4*k)
            nm2=None
            if b and P.r2o(b):
                t2=P.dw(b+0xc)
                if t2 and P.r2o(t2):
                    n2=P.dw(t2+0xc)
                    if n2 and P.r2o(n2): nm2=P.cstr(n2,120)
            base.append(nm2)
    return dict(col=col,sig=sig,off=off,cd=cdo,td=td,chd=chd,name=nm,nbase=nb,bases=base)
for a in (0x7eab58,0x7eab3c,0x7eab34,0x7eab2c,0x7eac08,0x7eabe8,0x7eabc8,0x7ea064,0x7ea084,0x7f47d0):
    r=rtti(a)
    print('vt 0x%x -> %s'%(a,{k:(hex(v) if isinstance(v,int) else v) for k,v in r.items()} if r else None))
