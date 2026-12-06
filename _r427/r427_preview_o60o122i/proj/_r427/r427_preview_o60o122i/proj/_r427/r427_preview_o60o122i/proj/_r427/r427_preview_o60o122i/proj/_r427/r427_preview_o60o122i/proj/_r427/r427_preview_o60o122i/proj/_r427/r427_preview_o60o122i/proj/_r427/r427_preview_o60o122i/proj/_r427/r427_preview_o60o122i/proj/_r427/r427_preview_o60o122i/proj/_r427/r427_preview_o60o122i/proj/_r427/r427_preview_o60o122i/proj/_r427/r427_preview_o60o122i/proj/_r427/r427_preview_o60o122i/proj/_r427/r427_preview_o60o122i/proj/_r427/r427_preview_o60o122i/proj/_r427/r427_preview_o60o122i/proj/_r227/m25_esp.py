# -*- coding: utf-8 -*-
"""R227 m25：0x7c2d00 的栈帧结算 —— 从入口到 0x7c2fb0 的 push/pop/add|sub esp 全序列，
定 [esp+0x10]/[esp+0x14]/[esp+0x18] 与形参的对应关系。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
print("== 0x7c2d00..0x7c2fc0 内全部栈操作 ==")
for a,sz,mn,ops in INS:
    if not (0x7c2d00<=a<0x7c2fc0): continue
    if mn=='push' or mn=='pop' or (mn in ('add','sub') and ops.startswith('esp,')):
        print("  %08x %-6s %-16s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== 0x7c2d00..0x7c30c0 内 ret / jmp 到 epilogue ==")
for a,sz,mn,ops in INS:
    if 0x7c2d00<=a<0x7c30c0 and (mn.startswith('ret') or (mn=='jmp' and int(ops,16)>=0x7c3080 if ops.startswith('0x') else False)):
        print("  %08x %-6s %-16s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== 0x7c3070..0x7c30c0 epilogue 区 ==")
for a,sz,mn,ops in INS:
    if 0x7c3070<=a<0x7c30c5:
        print("  %08x %-8s %-30s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
