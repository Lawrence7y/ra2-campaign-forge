# -*- coding: utf-8 -*-
"""R212: 0x7dabe8 真实宿主 = 反汇编对齐流（从 0x7da9cd 顺序流）"""
import sys,struct
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW
base=0x7da9cd
ins=list(X.md_d.disasm(R[X.r2o(base):X.r2o(0x7dac60)],base))
d={i.address:i for i in ins}
print('linear decoded %d ins from %08x to %08x'%(len(ins),ins[0].address,ins[-1].address))
print('0x7dabe8 是线性流里的指令起点?',0x7dabe8 in d)
print('0x7daa38 ret 与 0x7dabe8 关系：0x7daa38 是 jmp 目标还是块尾？')
for a in sorted(d):
    if 0x7daa20<=a<=0x7daa60 or 0x7dab80<=a<=0x7dac00:
        i=d[a]; print('   %08x %-9s %s'%(a,i.mnemonic,i.op_str))
