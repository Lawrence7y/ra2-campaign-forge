# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW=X.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=False
T=X.B['.text']; lo,hi=T['rawptr'],T['rawptr']+T['rawsize']
print('--- C4 movsd region 0x7d35a0..0x7d35e8')
o=X.r2o(0x7d35a0)
for i in md.disasm(RAW[o:o+0x48],0x7d35a0):
    print('   %x %-10s %s  [%s]'%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print('--- C4 bytes 0x7d35b4..0x7d35c0:',RAW[X.r2o(0x7d35b4):X.r2o(0x7d35b4)+12].hex())
# C6 第二口径：E8 绝对 rel 目标计数（逐字节，不依赖反汇编流水）
tg=[0x7d3482,0x7d386a,0x7d36ac,0x7d36d5,0x7d3679,0x7d5f31,0x7cd917,0x6be0cb,0x7d9fac]
e8={t:[] for t in tg}
for fo in range(lo,hi-5):
    if RAW[fo]==0xE8:
        rel=struct.unpack_from('<i',RAW,fo+1)[0]; t=T['va']+(fo-lo)+5+rel
        if t in e8: e8[t].append(T['va']+(fo-lo))
print('--- C6 E8-byte-scan counts:',{hex(k):len(v) for k,v in e8.items()})
for k,v in e8.items(): print('    ',hex(k),[hex(x) for x in v])
# 交叉：0x7d9fac / 0x6be0cb 是否有任何 E9/jcc 指向
for tgt in (0x7d9fac,0x6be0cb):
    h=[]
    for fo in range(lo,hi-6):
        b=RAW[fo]
        if b in (0xE8,0xE9):
            t=T['va']+(fo-lo)+5+struct.unpack_from('<i',RAW,fo+1)[0]
            if t==tgt: h.append((hex(T['va']+(fo-lo)),hex(b)))
        elif b==0x0F and 0x80<=RAW[fo+1]<=0x8F:
            t=T['va']+(fo-lo)+6+struct.unpack_from('<i',RAW,fo+2)[0]
            if t==tgt: h.append((hex(T['va']+(fo-lo)),'0f%02x'%RAW[fo+1]))
    print('--- rel-any to %#x:'%tgt,h)
