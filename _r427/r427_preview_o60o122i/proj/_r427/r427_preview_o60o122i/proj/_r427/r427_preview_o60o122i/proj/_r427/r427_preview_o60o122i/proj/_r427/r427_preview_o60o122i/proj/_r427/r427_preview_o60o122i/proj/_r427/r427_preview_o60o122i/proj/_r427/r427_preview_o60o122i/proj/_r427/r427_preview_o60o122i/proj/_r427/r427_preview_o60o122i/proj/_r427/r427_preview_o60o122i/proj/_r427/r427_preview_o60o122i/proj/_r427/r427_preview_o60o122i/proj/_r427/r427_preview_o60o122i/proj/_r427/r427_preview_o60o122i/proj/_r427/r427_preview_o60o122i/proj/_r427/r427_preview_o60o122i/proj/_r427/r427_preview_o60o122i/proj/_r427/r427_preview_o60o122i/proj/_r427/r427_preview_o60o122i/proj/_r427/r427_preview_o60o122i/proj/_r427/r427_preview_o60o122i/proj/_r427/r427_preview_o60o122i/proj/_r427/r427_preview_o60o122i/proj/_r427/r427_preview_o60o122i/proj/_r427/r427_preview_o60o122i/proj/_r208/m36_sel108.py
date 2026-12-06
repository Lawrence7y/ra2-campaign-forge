# -*- coding: utf-8 -*-
"""R208 m36：+0x108 选择子（读写站点）+ 0x7be4a0 附近同族 divide 块 + +0x6cc 共现检验
正控：0x7be72a 与 0x7be7d0 必须命中 +0x108 读
反控：假偏移 +0x118 命中数必须不同
"""
import sys,re,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
def scan(pat,lo=T0,hi=None):
    hi=hi or T1; out=[]
    off=lo
    while off<hi:
        term=min(hi,off+0x10000)
        for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
            if pat in op: out.append((a,mn,op))
        off=term
    return out
R108=scan('+ 0x108]'); R118=scan('+ 0x118]')
print('== +0x108 站点 n=%d'%len(R108))
for a,mn,op in R108: print('   %08x %-8s %s'%(a,mn,op))
print('== 反控 +0x118 n=%d'%len(R118))
# 共现：含 +0x6cc 读的函数是否也含 +0x6c4
def nearby(a,r=400):
    o=max(T0,a-r); return P.RAW[P.r2o(o):P.r2o(a+r)]
co=0; tot=0
for a,mn,op in scan('+ 0x6cc]'):
    if mn in ('mov','cmp','test','add','sub') and op.split(',')[0].strip()!='':
        tot+=1
        if b'\x86\x06' in nearby(a,500): co+=1
print('== +0x6cc 站点 %d；其中 ±500B 内出现 86 06（+0x6c4 编码尾部）的 = %d'%(tot,co))
# 0x7be4a0 区域
o=P.r2o(0x7be490)
for i in md.disasm(P.RAW[o:P.r2o(0x7be540)],0x7be490):
    print('  %08x %-20s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
