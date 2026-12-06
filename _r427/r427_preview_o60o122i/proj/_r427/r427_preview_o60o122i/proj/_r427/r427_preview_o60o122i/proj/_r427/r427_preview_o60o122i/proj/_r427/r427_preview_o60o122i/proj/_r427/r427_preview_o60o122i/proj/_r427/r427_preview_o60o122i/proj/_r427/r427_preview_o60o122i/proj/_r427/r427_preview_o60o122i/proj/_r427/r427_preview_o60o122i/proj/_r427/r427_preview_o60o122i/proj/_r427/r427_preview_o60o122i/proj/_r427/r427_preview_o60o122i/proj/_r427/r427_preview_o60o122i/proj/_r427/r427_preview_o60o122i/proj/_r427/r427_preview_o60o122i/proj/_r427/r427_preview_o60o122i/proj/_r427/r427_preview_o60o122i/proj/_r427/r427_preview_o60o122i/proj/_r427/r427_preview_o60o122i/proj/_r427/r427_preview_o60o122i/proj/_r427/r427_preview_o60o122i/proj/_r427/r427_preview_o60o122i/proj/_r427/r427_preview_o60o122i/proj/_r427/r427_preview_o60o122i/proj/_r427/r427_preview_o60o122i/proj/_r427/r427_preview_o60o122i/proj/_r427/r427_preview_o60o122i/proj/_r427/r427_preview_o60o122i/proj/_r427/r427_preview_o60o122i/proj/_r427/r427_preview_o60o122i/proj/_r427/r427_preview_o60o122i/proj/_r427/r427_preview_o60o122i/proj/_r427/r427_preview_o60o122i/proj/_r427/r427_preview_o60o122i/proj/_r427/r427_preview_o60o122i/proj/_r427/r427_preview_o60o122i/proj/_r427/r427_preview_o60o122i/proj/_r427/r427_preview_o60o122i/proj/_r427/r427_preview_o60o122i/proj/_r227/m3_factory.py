# -*- coding: utf-8 -*-
"""R227 m3：0x7c2590 VQA 工厂内 136B rep movsd 的源 esi 溯源 + 参数表 + 出参。只反汇编函数自身区间。"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32); md.skipdata=True
A,B = 0x7c2590, 0x7c2c60
code = DATA[f2o(A):f2o(B)]
INS=[(i.address,i.size,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(code,A)]
print("factory insn=%d range=[%08x,%08x)"%(len(INS),A,B))
print("\n== 1. 函数头 30 条 ==")
for a,s,m,o,bs in INS[:30]:
    print("  %08x %-8s %-30s %s"%(a,m,o,bs.hex()))
print("\n== 2. 引用 [ebp+..] 的指令（参数读取）==")
seen={}
for a,s,m,o,bs in INS:
    if '[ebp +' in o or '[ebp-' in o:
        seen.setdefault(o.split(',')[0] if ',' in o else o,[]).append(a)
for k,v in seen.items(): print("  %-28s %d 处 %s"%(k,len(v),['%08x'%x for x in v[:8]]))
print("\n== 3. esi 的所有写入/使用（复制源） ==")
for a,s,m,o,bs in INS:
    if 'esi' in o:
        print("  %08x %-8s %-30s %s"%(a,m,o,bs.hex()))
print("\n== 4. rep movs / rep stos 上下文 ==")
for k,(a,s,m,o,bs) in enumerate(INS):
    if 'rep' in m or m.startswith('movs') or m.startswith('stos') or 'repne' in m or 'repe' in m:
        for j in range(max(0,k-6),min(len(INS),k+4)):
            aa,ss,mm,oo,bb=INS[j]
            print("  %s %08x %-8s %-26s %s"%('=>' if j==k else '  ',aa,mm,oo,bb.hex()))
        print()
