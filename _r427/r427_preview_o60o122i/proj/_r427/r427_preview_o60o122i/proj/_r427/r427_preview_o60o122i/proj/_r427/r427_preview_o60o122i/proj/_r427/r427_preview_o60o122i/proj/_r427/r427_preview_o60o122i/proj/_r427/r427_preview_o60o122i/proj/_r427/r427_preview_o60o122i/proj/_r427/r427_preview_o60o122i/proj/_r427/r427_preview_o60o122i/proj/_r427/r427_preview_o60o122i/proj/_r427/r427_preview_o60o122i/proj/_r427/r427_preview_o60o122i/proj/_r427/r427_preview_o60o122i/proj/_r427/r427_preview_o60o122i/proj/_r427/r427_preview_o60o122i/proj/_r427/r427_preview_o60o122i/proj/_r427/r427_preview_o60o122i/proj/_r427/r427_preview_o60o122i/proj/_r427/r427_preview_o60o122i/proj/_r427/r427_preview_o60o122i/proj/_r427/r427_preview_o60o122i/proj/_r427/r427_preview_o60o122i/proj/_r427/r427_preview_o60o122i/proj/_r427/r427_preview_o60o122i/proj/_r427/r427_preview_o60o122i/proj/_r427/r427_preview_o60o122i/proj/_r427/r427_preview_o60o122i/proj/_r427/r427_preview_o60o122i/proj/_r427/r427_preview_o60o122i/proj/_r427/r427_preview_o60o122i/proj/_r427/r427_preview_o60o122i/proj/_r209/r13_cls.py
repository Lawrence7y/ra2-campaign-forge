# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x800):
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
def nm(td):
    s=P.cstr(td+8,200) if P.r2o(td) else None
    return s.decode('latin1') if s else None
def cls_of_vt(vt):
    col=P.dw(vt-4); td=P.dw(col) if col and P.r2o(col) else None
    chd=P.dw(col+0x10) if col and P.r2o(col) else None
    if chd and P.r2o(chd):
        nb=P.dw(chd+8) or 0; arr=P.dw(chd+0xc) or 0
        for k in range(min(nb,12)):
            bcd=P.dw(arr+4*k); bt=P.dw(bcd)
            n=nm(bt)
            if n and 'TypeList' not in n and 'VectorClass' not in n: return n
    return None
ins=rec(0x6832c0,0x800); ks=sorted(ins)
print('== 0x6832c0 ins=%d span=[0x%x,0x%x) rets=%s'%(len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]))
vts=[]
for a in ks:
    i=ins[a]
    if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [') and ',' in i.op_str and '0x7e' in i.op_str.split(',')[1]:
        v=int(i.op_str.split(',')[1].strip(),16)
        if 0x7e1000<=v<0x812000: vts.append((a,i.op_str.split(',')[0].strip(),v,cls_of_vt(v)))
print('vtable installs: %d'%len(vts))
for t in vts: print('   0x%x %s <- 0x%x %s'%(t[0],t[1],t[2],t[3]))
print('first 70 instructions:')
for a in ks[:70]: print('   0x%x %-26s %-8s %s'%(a,ins[a].bytes.hex(),ins[a].mnemonic,ins[a].op_str))
