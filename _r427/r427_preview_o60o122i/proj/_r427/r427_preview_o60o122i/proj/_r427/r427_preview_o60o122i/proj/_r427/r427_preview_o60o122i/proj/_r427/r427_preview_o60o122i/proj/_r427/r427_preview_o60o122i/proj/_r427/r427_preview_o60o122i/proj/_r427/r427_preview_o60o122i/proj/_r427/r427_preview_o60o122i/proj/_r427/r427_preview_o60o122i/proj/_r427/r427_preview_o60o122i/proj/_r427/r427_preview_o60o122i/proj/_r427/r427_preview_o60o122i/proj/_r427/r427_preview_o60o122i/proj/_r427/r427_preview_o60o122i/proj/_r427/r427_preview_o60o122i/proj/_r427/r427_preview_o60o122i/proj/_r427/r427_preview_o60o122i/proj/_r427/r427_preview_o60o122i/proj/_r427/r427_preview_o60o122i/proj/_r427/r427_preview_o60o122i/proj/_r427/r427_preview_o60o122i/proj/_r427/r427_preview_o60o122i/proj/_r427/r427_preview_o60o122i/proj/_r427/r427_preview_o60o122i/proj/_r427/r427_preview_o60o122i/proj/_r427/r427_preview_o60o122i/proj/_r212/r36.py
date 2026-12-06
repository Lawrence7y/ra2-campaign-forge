# -*- coding: utf-8 -*-
"""R212: CRT 启动序 0x7cd800 段 + 0x7dabe8 宿主线性定位 + 前驱 CFG 口径"""
import sys,struct,re
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
print('== 0x7cd880..0x7cd8d0 ==')
for i in list(X.md_d.disasm(R[X.r2o(0x7cd880):X.r2o(0x7cd8d0)],0x7cd880)):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
print('== 0x7dabe8 宿主：线性连续法（无 ret 中断）==')
for back in range(0x7dabe8-1, 0x7da000, -1):
    o=X.r2o(back)
    if R[o:o+3]!=b'\x55\x8b\xec': continue
    ins=list(X.md_d.disasm(R[o:X.r2o(0x7dac20)],back))
    addrs=[i.address for i in ins]
    if 0x7dabe8 in addrs:
        rets=[i.address for i in ins if i.mnemonic.startswith('ret') and i.address<0x7dabe8]
        print('  cand %08x contiguous_to_site=%s rets_before=%s ins_to_7dac20=%d'%(back,not rets,[hex(x) for x in rets][:4],len(ins)))
        if not rets:
            print('  head:',['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ins[:5]])
            print('  0x7dabe8 ctx:',['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ins if 0x7dabd0<=i.address<=0x7dabf0])
            break
print('== 0x7dabe8 所在区域的 call 目标集合（识别函数族）==')
import json
C=json.load(open('_r212/r4_calls.json'))['calls']
print('  0x7dabe8 前后 0x60 内的 E8:')
for a in range(0x7dab90,0x7dac50,1):
    o=X.r2o(a)
    if o and R[o]==0xe8:
        rel=struct.unpack_from('<i',R,o+1)[0]
        print('   %08x -> %08x'%(a,(a+5+rel)&0xffffffff))
