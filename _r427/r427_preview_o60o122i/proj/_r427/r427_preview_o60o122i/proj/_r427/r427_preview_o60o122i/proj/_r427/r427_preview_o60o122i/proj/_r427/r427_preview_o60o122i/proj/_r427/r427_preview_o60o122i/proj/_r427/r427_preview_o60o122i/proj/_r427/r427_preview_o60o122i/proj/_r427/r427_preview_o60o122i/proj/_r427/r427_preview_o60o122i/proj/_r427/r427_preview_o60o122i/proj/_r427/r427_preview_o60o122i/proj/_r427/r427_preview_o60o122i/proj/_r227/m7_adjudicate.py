# -*- coding: utf-8 -*-
"""R227 m7 一次性取证：
A 0x40807e..0x4080a8 基址对齐序列（裁定 0x408095 vs 0x408093 真起点）
B f2/f3 写站点上游字符串（0x843008/0x842ffc/0x81a7ec/0x842dc4/0x843028）实测 ASCII
C VQA 工厂 0x7c2590 的全部调用点（基址对齐 call rel32）+ 每站点前 24 字节 setup
D 工厂 [esp+0x10] 局部（ecx 入参）读取点 + 尾部 0x7c2bd0..0x7c2c60
E 正控/反控：0x7be670 调用点复算（应恰 1 处 0x7c2bff）"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[]
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    INS.append((a,sz,mn,ops))
ADDR=[i[0] for i in INS]
import bisect
def idx(a):
    k=bisect.bisect_left(ADDR,a); return k if k<len(ADDR) and ADDR[k]==a else -1

print("== A 0x40807e..0x4080a8 基址对齐 ==")
prev=None
for a,sz,mn,ops in INS:
    if 0x408070<=a<0x4080aa:
        print("  %08x %-8s %-30s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex())); prev=a
print("  (0x408093 在指令集中: %s ; 0x408095: %s)"%(idx(0x408093)>=0, idx(0x408095)>=0))
print("  原始字节 0x40808b..0x4080a0: "+DATA[f2o(0x40808b):f2o(0x4080a0)].hex())
print("  注：c6 86 f3 00 00 00 00 = mov byte[esi+0xf3],0，7 B；若起点 0x408093 则覆盖 0x408093..0x40809a")

print("\n== B 字段名 ASCII 实测 ==")
for va in (0x843008,0x842ffc,0x81a7ec,0x842dc4,0x843028,0x842fc8,0x842fe4,0x843024):
    b=DATA[f2o(va):f2o(va)+40]
    s=b.split(b'\x00')[0]
    print("  %08x (%s) %r"%(va,sec_of(va),s))

print("\n== C 0x7c2590 调用点（对齐 call）==")
calls=[(a,mn,ops) for a,sz,mn,ops in INS if mn=='call' and ops in ('0x7c2590',)]
print("  count=%d"%len(calls))
for a,mn,ops in calls:
    k=idx(a)
    print("  --- call @%08x ---"%a)
    for j in range(max(0,k-8),k+2):
        aa,ss,mm,oo=INS[j]
        print("     %s %08x %-7s %-30s %s"%('=>' if aa==a else '  ',aa,mm,oo,DATA[f2o(aa):f2o(aa)+ss].hex()))

print("\n== D 工厂内 [esp+0x10] 与尾部 ==")
A,B=0x7c2590,0x7c2c60
F=[(i.address,i.size,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(DATA[f2o(A):f2o(B)],A)]
for a,s,m,o,bs in F:
    if '[esp + 0x10]' in o or '[esp + 0x24]' in o:
        print("  %08x %-8s %-30s %s"%(a,m,o,bs.hex()))
print("  --- tail 0x7c2bd0 ---")
for a,s,m,o,bs in F:
    if a>=0x7c2bd0: print("  %08x %-8s %-30s %s"%(a,m,o,bs.hex()))

print("\n== E 正控：0x7be670 调用点 ==")
r=[a for a,sz,mn,ops in INS if mn=='call' and ops=='0x7be670']
print("  %s (期望恰 1 处 0x7c2bff)"%['%08x'%x for x in r])
print("\n== F 反控：0x7c2c60 调用点计数（工厂失败出口目标）==")
r2=[a for a,sz,mn,ops in INS if mn=='call' and ops=='0x7c2c60']
print("  count=%d %s"%(len(r2),['%08x'%x for x in r2[:16]]))
