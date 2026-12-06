# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x1000):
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
    b=P.cstr(td+8,200) if td and P.r2o(td) else None
    return b.decode('latin1') if b else None
def cls_of(vt):
    col=P.dw(vt-4); chd=P.dw(col+0x10) if col and P.r2o(col) else None
    if chd and P.r2o(chd):
        nb=P.dw(chd+8) or 0; arr=P.dw(chd+0xc) or 0
        names=[]
        for k in range(min(nb,12)):
            bcd=P.dw(arr+4*k); bt=P.dw(bcd); names.append(nm(bt))
        return names
    return None
for f in (0x6b8ae0,0x6e57f0,0x6e5820,0x683610):
    ii=rec(f,0x600); kk=sorted(ii)
    print('== 0x%x ins=%d span=[0x%x,0x%x) rets=%s'%(f,len(ii),kk[0],ii[kk[-1]].address+ii[kk[-1]].size,[(hex(a),ii[a].bytes.hex()) for a in kk if ii[a].mnemonic.startswith('ret')]))
    for a in kk:
        i=ii[a]
        if i.mnemonic=='mov' and re.search(r', 0x7e[0-9a-f]{4}$',i.op_str):
            v=int(i.op_str.split(',')[1].strip(),16)
            print('    0x%x %-26s %-8s %s  cls=%s'%(a,i.bytes.hex(),i.mnemonic,i.op_str,cls_of(v) if 0x7e1000<=v<0x812000 else '?'))
print('== 0x6f2060..0x6f20b0 context ==')
lo=0x6f2060; b=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x60],lo))
for i in b: print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== 0x5c2d00 region funcs using +0x11e4 / +0x11e8 ==')
for off in (0x11e4,0x11e8):
    pass
