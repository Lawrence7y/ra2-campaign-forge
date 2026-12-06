# -*- coding: utf-8 -*-
"""R209-s10i: 两个多出槽的原始字节 + 7 槽语义标签定案 + 判据汇总"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
def inr(v,r): return r[0]<=v<r[1]
res={}
# 那两个 ?AU 槽：直接打印其 COL 结构
def colat(slot_addr):
    col=P.dw(slot_addr); td=P.dw(col+0xc) if col else None
    nm=P.cstr(td+8,120) if td and (inr(td,RD) or inr(td,DA)) else None
    return {'slot':hex(slot_addr),'col':hex(col) if col else None,
            'td':hex(td) if td else None,'name':nm.decode('latin1') if nm else None,
            'col_words':[hex(x) for x in struct.unpack_from('<5I',RAW,P.r2o(col))] if col else None,
            'td_words':[hex(x) for x in struct.unpack_from('<3I',RAW,P.r2o(td))] if td else None}
res['extra_au']=[colat(a) for a in (0x7eb730,0x7eb738)]
# 这两个"vtable"起始处是否真有 .text 槽
for a in (0x7eb730,0x7eb738):
    w=[hex(P.dw(a+4*i) or 0) for i in range(4)]
    res['extra_au_next_%x'%a]={'words_after':w,'first_is_text':P.where(P.dw(a))=='.text'}
# 7 槽语义标签（基于 0x7eac28 与 0x7e4db8 逐槽行为）
def bd(va,lim=300):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
SLOT=[0x512ae0,0x512c40,0x512c80,0x512d30,0x512d60,0x512da0,0x5128f0]
sem=[]
for i,s in enumerate(SLOT):
    ins=bd(s)
    writes=[x.op_str for x in ins if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [') and ', 0x' in x.op_str]
    d=[x.op_str for x in ins if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [')]
    sem.append({'slot':i,'va':hex(s),'n':len(ins),'ret':[x.op_str for x in ins if x.mnemonic=='ret'],
        'imm_writes':writes,'calls':[x.op_str for x in ins if x.mnemonic=='call'],
        'has_free':any(x.mnemonic=='call' and x.op_str=='0x7c8b3d' for x in ins),
        'has_new':any(x.mnemonic=='call' and x.op_str=='0x7c8e17' for x in ins),
        'has_retbool':any(x.mnemonic=='mov' and x.op_str=='al, 1' for x in ins),
        'self_vt':[x.op_str for x in ins if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [esi], 0x')]})
res['slot_semantics']=sem
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
