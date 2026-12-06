# -*- coding: utf-8 -*-
"""R208 第三段：以「全局变量簇共成员」为新判据反查宿主类名。
0xb1d380..0xb1d500 簇 + 0x87e7xx 时间槽。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0=P.B['.text']['lo']; T1=P.B['.text']['hi_file']
INS=[]; off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for t in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off): INS.append(t)
    off=term
print('INS',len(INS))
# 1) 找所有引用 0xb1d380..0xb1d500 的指令，取其所在函数（向前回溯到 ret 后的入口）
targets={}
for (a,sz,mn,op) in INS:
    for m in re.finditer(r'0x(b1d[0-9a-f]{3})',op):
        v=int(m.group(1),16)
        if 0xb1d380<=v<0xb1d500: targets.setdefault(v,[]).append((a,mn,op))
print('\n=== 引用 0xb1d380..0xb1d500 的全局变量 : 站点数 ===')
for v in sorted(targets): print('  0x%x  %d 站  首站 0x%x'%(v,len(targets[v]),targets[v][0][0]))
print('\n=== 逐站明细 ===')
for v in sorted(targets):
    for (a,mn,op) in targets[v]: print('  0x%x  %-8s %s'%(a,mn,op))
