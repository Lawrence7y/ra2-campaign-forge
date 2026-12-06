# -*- coding: utf-8 -*-
"""R227 m4：VQA 工厂 0x7c2590 描述符结构还原 —— ebp 被复用为 lea ebp,[ebx+0x40]，所有 [ebp+N] 实为
复制后的描述符副本字段；输出全部字段访问 + 出参/参数契约。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
A,B=0x7c2590,0x7c2c60
INS=[(i.address,i.size,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(DATA[f2o(A):f2o(B)],A)]
print("== 1. ebp 的全部写点（确认 0x7c263e 之后 ebp 语义变为 ebx+0x40）==")
for a,s,m,o,bs in INS:
    if m in ('lea','mov','pop','push','add','sub','xor','or','and','inc','dec') and o.split(',')[0].strip()=='ebp':
        print("  %08x %-7s %-28s %s"%(a,m,o,bs.hex()))
print("\n== 2. 所有 [ebp + N] 访问（= 描述符副本字段，偏移需 +0x40 转对象偏移）==")
for a,s,m,o,bs in INS:
    if '[ebp' in o:
        print("  %08x %-8s %-34s obj_off=%s %s"%(a,m,o,
            ('0x%x'%(int(o.split('[ebp + ')[1].split(']')[0],16)+0x40)) if '[ebp + ' in o else ('0x40'), bs.hex()))
print("\n== 3. 描述符宽度自洽：复制 0x22 dword = 136 B，最大被访问字段 ==")
import re
mx=0
for a,s,m,o,bs in INS:
    for mm in re.finditer(r'\[ebp \+ (0x[0-9a-f]+|\d+)\]',o):
        v=int(mm.group(1),16) if mm.group(1).startswith('0x') else int(mm.group(1)); mx=max(mx,v)
print("  max [ebp+N] = 0x%x (= 对象 +0x%x)；136 B 副本覆盖 0..0x87"%(mx,mx+0x40))
print("\n== 4. 尾部出口 0x7c2c40..0x7c2c60 ==")
for a,s,m,o,bs in INS:
    if a>=0x7c2c30: print("  %08x %-8s %-30s %s"%(a,m,o,bs.hex()))
print("\n== 5. 全部 ret 与失败码 ==")
for a,s,m,o,bs in INS:
    if m.startswith('ret'): print("  %08x %-8s %s"%(a,m,bs.hex()))
