# -*- coding: utf-8 -*-
"""R208 m31：0x408080 三到达点的宿主函数定位（call/jmp 目标集 + 最近前驱 + 体内 vftable 立即数）
正控：0x408080 自身必须在到达集内(N 处)；0x6f06e0 在 call 目标集内
反控：取一个非目标地址 0x720740 必须归到同一宿主或报 UNRESOLVED
"""
import sys,re,collections,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
tgt=set(); calls={}
off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
        if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op.strip()):
            t=op.strip()
            if t!='0x0':
                v=int(t,16)
                if P.where(v)=='.text':
                    tgt.add(v); calls.setdefault(v,[]).append(a)
    off=term
tg=sorted(tgt)
import bisect
print('call/jmp 目标集 size=%d'%len(tg))
def host(a):
    i=bisect.bisect_right(tg,a)-1
    return tg[i] if i>=0 else None
def bodyn(s):
    o=P.r2o(s); b=[]
    for i in md.disasm(P.RAW[o:o+6000],s):
        b.append(i)
        if i.mnemonic.startswith('ret'): 
            # continue a bit to check pad
            pass
        if len(b)>2000: break
    return b
for a in (0x72073e,0x752311,0x752afc,0x720740,0x5bc8cd):
    h=host(a)
    print('== %08x host=%s'%(a,hex(h) if h else 'None'))
    if h:
        b=bodyn(h)
        # vftable 立即数安装（mov dword ptr [reg(+off)], imm32 -> .rdata/.data 且其后连续 .text）
        vt=[]
        for i in b:
            if i.mnemonic=='mov' and re.search(r'dword ptr \[[^\]]+\], 0x[0-9a-f]+$',i.op_str):
                v=int(i.op_str.rsplit('0x',1)[1],16)
                if P.where(v) in ('.rdata','.data'):
                    w=P.dw(v)
                    if P.where(w)=='.text': vt.append((i.address,v))
        print('   body n=%d range=[0x%x,0x%x) vftable_imm=%d %s'%(len(b),b[0].address,b[-1].address+b[-1].size,len(vt),[(hex(x),hex(y)) for x,y in vt[:6]]))
        # 该宿主被谁 call
        cs=calls.get(h,[])
        print('   callers n=%d %s'%(len(cs),[hex(x) for x in cs[:8]]))
