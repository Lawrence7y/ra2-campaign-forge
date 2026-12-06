# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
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
def name_of_td(td):
    no=P.dw(td+0xc); return P.cstr(no,200) if no and P.r2o(no) else None
print('--- full RTTI names ---')
for a in (0x7eab58,0x7eab3c,0x7eab34,0x7eab2c,0x7eac28,0x7eac48,0x7eac68,0x7eac08,0x7eabe8,0x7eabc8,0x7ea064,0x7ea084):
    col=P.dw(a-4); td=P.dw(col); off=P.dw(col+4); chd=P.dw(col+0x10)
    nm=name_of_td(td)
    hdrs=''
    if chd and P.r2o(chd):
        nb=P.dw(chd+8); arr=P.dw(chd+0xc); names=[]
        for k in range(min(nb or 0,12)):
            bcd=P.dw(arr+4*k); bt=P.dw(bcd)
            names.append(name_of_td(bt))
        hdrs='numBase=%s %s'%(nb,names)
    print('vt 0x%x col=0x%x mdisp=0x%x td=0x%x %s | %s'%(a,col,off,td,nm,hdrs))
print('--- ctor 0x4e6fe0 / dtor 0x4e7020 / 0x4e7050 ---')
for e,cap in ((0x4e6fe0,0x40),(0x4e7020,0x80),(0x4e7050,0x40)):
    ins=rec(e,cap); 
    if not ins: print(' 0x%x empty'%e); continue
    ks=sorted(ins); print(' 0x%x ins=%d [0x%x,0x%x)'%(e,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size))
    for a in ks: print('    0x%x %-24s %-8s %s'%(a,ins[a].bytes.hex(),ins[a].mnemonic,ins[a].op_str))
print('--- new ctor call sites context ---')
for site in (0x5126ea,0x6c3d51,0x4755b8):
    print(' site 0x%x:'%site)
    for a in range(site-0x30,site+0x14,1):
        pass
    # linear decode 0x60 bytes before
    b=list(md.disasm(P.RAW[P.r2o(site-0x40):P.r2o(site-0x40)+0x40+8],site-0x40))
    for i in b:
        if i.address<=site+4: print('    0x%x %-24s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
