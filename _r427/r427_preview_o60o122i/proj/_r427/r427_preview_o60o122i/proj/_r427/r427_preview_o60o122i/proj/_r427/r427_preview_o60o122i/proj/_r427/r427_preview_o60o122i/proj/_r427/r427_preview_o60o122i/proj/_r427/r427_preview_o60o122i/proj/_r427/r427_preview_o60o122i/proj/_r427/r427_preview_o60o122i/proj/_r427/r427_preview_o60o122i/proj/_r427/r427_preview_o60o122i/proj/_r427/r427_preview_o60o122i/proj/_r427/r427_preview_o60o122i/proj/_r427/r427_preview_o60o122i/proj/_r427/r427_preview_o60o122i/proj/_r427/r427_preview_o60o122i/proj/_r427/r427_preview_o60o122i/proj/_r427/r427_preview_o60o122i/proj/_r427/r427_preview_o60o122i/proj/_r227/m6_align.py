# -*- coding: utf-8 -*-
"""R227 m6：口径裁定 —— 0x6f07d9 / 0x408095 是否为真指令起点。
方法：从 .text 基址 0x401000 顺序线性扫描（skipdata），打印这些窗口内的『基址对齐指令序列』，
再用『向后回溯最小字节数可同时解出前者』的歧义度量 + 区块统计（是否含 ASCII/是否被 ret+填充包围）判定。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
WINS=[(0x6f0780,0x6f0810),(0x6f1330,0x6f13c0),(0x6f1720,0x6f1790),(0x408050,0x4080b0),(0x7c36f0,0x7c3740)]
cur={w:[] for w in WINS}
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    for w in WINS:
        if w[0]<=a<w[1]: cur[w].append((a,sz,mn,ops))
for w in WINS:
    print("=== 基址对齐 [%08x,%08x) sec=%s ==="%(w[0],w[1],sec_of(w[0])))
    prev=None
    for a,sz,mn,ops in cur[w]:
        gap = (a-prev) if prev is not None else 0
        print("  %08x %-8s %-32s %s%s"%(a,mn,ops,
            DATA[f2o(a):f2o(a)+sz].hex(), "  <GAP %d>"%gap if gap else ""))
        prev=a+sz
    print()
print("=== 0x6f07c0..0x6f0800 原始字节 ===")
print("  "+DATA[f2o(0x6f07c0):f2o(0x6f0800)].hex())
print("=== 0x408060..0x4080a0 原始字节 ===")
print("  "+DATA[f2o(0x408060):f2o(0x4080a0)].hex())
