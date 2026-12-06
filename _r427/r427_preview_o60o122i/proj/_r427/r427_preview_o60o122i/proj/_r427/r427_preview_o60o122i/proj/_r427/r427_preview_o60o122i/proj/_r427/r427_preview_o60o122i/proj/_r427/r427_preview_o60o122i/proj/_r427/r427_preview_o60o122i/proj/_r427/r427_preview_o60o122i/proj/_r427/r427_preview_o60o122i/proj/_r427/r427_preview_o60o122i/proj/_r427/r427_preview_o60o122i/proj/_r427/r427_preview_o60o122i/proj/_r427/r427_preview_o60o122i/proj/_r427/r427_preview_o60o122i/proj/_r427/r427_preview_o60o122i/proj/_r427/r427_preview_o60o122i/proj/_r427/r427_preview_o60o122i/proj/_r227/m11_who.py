# -*- coding: utf-8 -*-
"""R227 m11：VQA 对象 +0xf2/+0xf3 的初值来源 —— 工厂内 ebx 赋值链 + [esp+0x10] 的用途 + 0x7be670 键值可用性。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
A,B=0x7c2590,0x7c2c60
INS=[(i.address,i.size,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(DATA[f2o(A):f2o(B)],A)]
print("== A 0x7c25d0..0x7c26d0（分配 + 复制 + [esp+0x10] 首次使用）==")
for a,s,m,o,bs in INS:
    if 0x7c25d0<=a<0x7c26d0:
        print("  %08x %-8s %-34s %s"%(a,m,o,bs.hex()))
print("\n== B ebx 的全部写点 ==")
for a,s,m,o,bs in INS:
    d=o.split(', ')[0] if ', ' in o else ''
    if d=='ebx' or d=='bx' or d=='bl' or d=='bh' or (m=='pop' and o=='ebx'):
        print("  %08x %-8s %-30s %s"%(a,m,o,bs.hex()))
print("\n== C [esp+0x10] 使用点上下文 ==")
for k,(a,s,m,o,bs) in enumerate(INS):
    if '[esp + 0x10]' in o:
        print("  --- %08x ---"%a)
        for j in range(max(0,k-4),min(len(INS),k+5)):
            aa,ss,mm,oo,bb=INS[j]
            print("     %s %08x %-8s %-30s %s"%('=>' if aa==a else '  ',aa,mm,oo,bb.hex()))
print("\n== D 0x7c2a90..0x7c2b00 ==")
for a,s,m,o,bs in INS:
    if 0x7c2a90<=a<0x7c2b00:
        print("  %08x %-8s %-34s %s"%(a,m,o,bs.hex()))
