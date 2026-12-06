# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]; THI=TLO+S['rawsize']
def istext(v): return TLO<=v<THI
def rtti(addr):
    col=P.dw(addr-4)
    if col is None or not P.r2o(col): return (None,None,None,None)
    td=P.dw(col); 
    if td is None or not P.r2o(td): return (col,td,None,None)
    no=P.dw(td+0xc); chd=P.dw(td+0x10)
    nm=P.cstr(no,200) if no and P.r2o(no) else None
    nb=P.dw(chd+8) if chd and P.r2o(chd) else None
    return (col,td,nm,nb)
def slots(va,limit=40):
    out=[]
    for k in range(limit):
        v=P.dw(va+4*k)
        if v is None or not istext(v): break
        out.append(v)
    return out
print('--- vtables ---')
for a in (0x7eab58,0x7eab3c,0x7eab34,0x7eab2c,0x7eac08,0x7eabe8,0x7eabc8,0x7ea064,0x7ea084):
    sl=slots(a); col,td,nm,nb=rtti(a)
    print('0x%x slots=%2d name=%r col=0x%x td=0x%x numBase=%s first6=%s'%(a,len(sl),nm,col or 0,td or 0,nb,[hex(x) for x in sl[:8]]))
    tail=P.dw(a+4*len(sl)); print('    slot[%d]=0x%x (non-text stop); next4=%s'%(len(sl),tail or 0,[hex(P.dw(a+4*len(sl)+4*k) or 0) for k in range(3)]))
print('--- RTTI of 0x7ea064/0x7ea084 chains (COL-based) ---')
for a in (0x7ea064,0x7ea084,0x7ea074,0x7ea094):
    col=P.dw(a-4); td=P.dw(col) if col and P.r2o(col) else None
    print('  cov 0x%x prev4=0x%x -> td=0x%x'%(a,col or 0,td or 0))
print('--- function 0x4e6f00 region (global vector ctor/dtor) ---')
def rec(entry,cap=0x300):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return ins
for e in (0x4e6fb0,0x4e6fc0,0x4e6f90,0x4e6fe0):
    ins=rec(e,0x200)
    if not ins: continue
    ks=sorted(ins)
    hit=[a for a in ks if '0xa83c' in ins[a].op_str]
    if hit:
        print(' entry 0x%x ins=%d span=[0x%x,0x%x) rets=%s'%(e,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[hex(a) for a in ks if ins[a].mnemonic.startswith('ret')]))
        for a in ks: print('    0x%x %-24s %-8s %s'%(a,ins[a].bytes.hex(),ins[a].mnemonic,ins[a].op_str))
