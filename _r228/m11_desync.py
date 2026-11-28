# -*- coding: utf-8 -*-
"""R228 m11：线性扫描 desync 取证（0x408080 / 0x410800 不在 IDX）"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
for t in (0x408080,0x410800,0x6f06e0):
    k=bisect.bisect_right(ADDR,t)-1
    print("目标 %08x : 最近覆盖 %08x mn=%s ops=%s size=%s  -> 覆盖到 %08x ; 是否边界=%s"%(
        t,INS[k][0],INS[k][2],INS[k][3],INS[k][1],INS[k][0]+INS[k][1],t in set(a for a,_,_,_ in INS)))
print("\n== 原始字节 0x408070..0x4080a0 ==")
print("  ",DATA[f2o(0x408070):f2o(0x4080a0)].hex())
print("== 线性流在 0x408060..0x4080a0 的解 ==")
for ad,sz,mn,ops in INS:
    if 0x408050<=ad<=0x4080a0: print("   %08x %-10s %-40s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
print("\n== 从 0x408080 直接起 disasm ==")
for i in md.disasm(DATA[f2o(0x408080):f2o(0x408080)+48],0x408080):
    print("   %08x %-10s %-40s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("\n== 从 0x410800 直接起 disasm ==")
for i in md.disasm(DATA[f2o(0x410800):f2o(0x410800)+48],0x410800):
    print("   %08x %-10s %-40s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("\n== 线性流在 0x4107f0..0x410830 的解 ==")
for ad,sz,mn,ops in INS:
    if 0x4107f0<=ad<=0x410830: print("   %08x %-10s %-40s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
print("\n== 全 .text 中 skipdata 跳过的区间统计（mn=='(bad)' 或 '.byte'）==")
bad=[(a,sz,mn) for a,sz,mn,ops in INS if mn.startswith('(') or mn=='.byte']
print("  跳过指令数 =",len(bad))
for a,sz,mn in bad[:10]: print("   %08x sz=%d mn=%s"%(a,sz,mn))
