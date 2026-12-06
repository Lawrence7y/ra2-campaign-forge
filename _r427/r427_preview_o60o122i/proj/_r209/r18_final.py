# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
def nm(td):
    b=P.cstr(td+8,200) if td and P.r2o(td) else None
    return b.decode('latin1') if b else None
def chain(addr):
    col=P.dw(addr-4) or 0; mdisp=P.dw(col+4) if P.r2o(col) else 0; chd=P.dw(col+0x10) if P.r2o(col) else 0
    names=[]
    if chd and P.r2o(chd):
        nb=P.dw(chd+8) or 0; arr=P.dw(chd+0xc) or 0
        for k in range(min(nb,12)):
            bcd=P.dw(arr+4*k); bt=P.dw(bcd); names.append((P.dw(bcd+4),nm(bt)))
    return 'vt=0x%x col=0x%x mdisp=%d %s'%(addr,col,mdisp,names)
for a in (0x7e4e18,0x7e4dd8):
    print(chain(a))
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
for t in (0x4ec940,0x65c7e0,0x65c6d0):
    ins=rec(t,0x400); ks=sorted(ins)
    print('== 0x%x ins=%d span=[0x%x,0x%x) rets=%s'%(t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]))
    for a in ks[:45]: print('   0x%x %-26s %-8s %s'%(a,ins[a].bytes.hex(),ins[a].mnemonic,ins[a].op_str))
# 0x6f2060 context: decode from 0x6f2060
print('== 0x6f2070..0x6f20a8 ==')
o=P.r2o(0x6f2070)
for i in md.disasm(P.RAW[o:o+0x40],0x6f2070): print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
