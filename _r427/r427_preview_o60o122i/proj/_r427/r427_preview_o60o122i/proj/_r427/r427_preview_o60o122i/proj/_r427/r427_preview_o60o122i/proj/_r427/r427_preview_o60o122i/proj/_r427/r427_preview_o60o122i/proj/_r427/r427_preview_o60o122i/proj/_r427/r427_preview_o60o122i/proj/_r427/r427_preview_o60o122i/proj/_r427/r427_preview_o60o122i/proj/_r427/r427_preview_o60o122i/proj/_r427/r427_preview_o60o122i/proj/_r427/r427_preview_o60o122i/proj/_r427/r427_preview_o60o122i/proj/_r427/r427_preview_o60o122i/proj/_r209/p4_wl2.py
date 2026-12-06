# -*- coding: utf-8 -*-
"""③c 0x510e10/0x510fb0/0x510d20/0x510ea0/0x510f40 与 0x117b 八值家族的关系。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def ins_of(entry,cap=0x800):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i
            mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return ins
def show(t,cap=0x800,name=''):
    ins=ins_of(t,cap); ks=sorted(ins)
    rts=[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]
    print('='*10,'%s 0x%x ins=%d [0x%x,0x%x) rets=%d %s'%(name,t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,len(rts),rts))
    for a in ks:
        i=ins[a]; s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('  %04x %-20s %-42s%s'%(a,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
for t,n in ((0x510d20,'WL_PUSH'),(0x510e10,'WL_WRITE'),(0x510ea0,'WL_?'),(0x510f40,'WL_?2'),(0x510fb0,'TO_IDX')):
    show(t,0x200,n)
