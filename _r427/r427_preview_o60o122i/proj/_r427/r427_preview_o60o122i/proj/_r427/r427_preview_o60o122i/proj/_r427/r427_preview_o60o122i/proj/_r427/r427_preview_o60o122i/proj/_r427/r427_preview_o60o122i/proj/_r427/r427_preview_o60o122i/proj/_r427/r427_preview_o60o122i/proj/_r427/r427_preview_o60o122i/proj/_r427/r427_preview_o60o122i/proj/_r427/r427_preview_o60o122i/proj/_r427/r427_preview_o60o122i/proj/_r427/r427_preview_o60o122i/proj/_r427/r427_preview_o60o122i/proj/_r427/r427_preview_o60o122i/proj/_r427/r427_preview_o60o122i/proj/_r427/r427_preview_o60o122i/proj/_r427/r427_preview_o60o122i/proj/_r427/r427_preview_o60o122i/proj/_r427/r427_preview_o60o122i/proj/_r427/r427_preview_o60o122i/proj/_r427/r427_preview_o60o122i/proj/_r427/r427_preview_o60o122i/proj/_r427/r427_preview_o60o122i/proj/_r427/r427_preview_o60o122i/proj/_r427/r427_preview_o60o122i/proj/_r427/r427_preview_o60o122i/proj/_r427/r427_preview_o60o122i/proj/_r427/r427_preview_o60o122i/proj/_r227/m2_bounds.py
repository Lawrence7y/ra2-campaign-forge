# -*- coding: utf-8 -*-
"""R227 m2：5 个写站点的所属函数边界（ret+填充法）+ 站点上下文 + 0x7c2590 内 136B 复制源来源。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32); md.skipdata = True
code = DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[]
for a,sz,mn,ops in md.disasm_lite(code, TEXT_VA0):
    INS.append((a,sz,mn,ops))
print("insn=%d  span=[%08x,%08x)"%(len(INS),TEXT_VA0,TEXT_VA1))
ADDR=[i[0] for i in INS]
import bisect
def idx(a):
    k=bisect.bisect_left(ADDR,a)
    return k if k<len(ADDR) and ADDR[k]==a else -1
def is_boundary_byte(a):
    # 前 1..16 字节是否 ret/int3 + 0x90 填充尾部
    prev=DATA[f2o(a-16):f2o(a)]
    return prev.hex()
def enclosing(a):
    """向前找最近的 ret(c3/c2)/int3(cc) 结束 + 其后全 0x90/0xcc 填充的位置"""
    k=idx(a)
    if k<0: return None
    for j in range(k,-1,-1):
        ad,sz,mn,ops=INS[j]
        if j==k: continue
        if mn in ('ret','retf') :
            # 检查 j 结尾到 a 之间是否全是填充 90/cc
            end=ad+sz
            blob=DATA[f2o(end):f2o(a)]
            if all(b in (0x90,0xcc) for b in blob):
                return (INS[j+1][0] if j+1<len(INS) else None, ad, len(blob))
    return None
print("\n== 1. 五个写站点：所属函数入口 + 填充 ==")
W=[0x408095,0x6f07d9,0x6f07df,0x6f138b,0x6f13ab]
for a in W:
    e=enclosing(a)
    print("  site=%08x sec=%s -> entry=%s (前一 ret=%s pad=%d)"%(a,sec_of(a),
          ('%08x'%e[0]) if e and e[0] else '?', ('%08x'%e[1]) if e else '?', e[2] if e else -1))
print("\n== 2. 站点上下文 +/-24 insn ==")
for a in W:
    k=idx(a)
    print("  --- %08x ---"%a)
    for j in range(max(0,k-8),min(len(INS),k+9)):
        ad,sz,mn,ops=INS[j]
        print("    %s %08x %-7s %s"%('=>' if ad==a else '  ',ad,mn,ops))
print("\n== 3. 全部 19 站点所属函数去重 ==")
S=[0x408095,0x6f07d9,0x6f07df,0x6f1371,0x6f138b,0x6f1391,0x6f13ab,0x6f1756,0x6f176a,
   0x7bd6bb,0x7bd6c6,0x7bda4a,0x7bda55,0x7be67e,0x7be68f,0x7be6b8,0x7be6c3,0x7c3712,0x7c3720]
ents=set()
for a in S:
    e=enclosing(a); ents.add(e[0] if e else None)
    print("  %08x -> %s"%(a, ('%08x'%e[0]) if e and e[0] else '?'))
print("  unique entries: %s"%sorted('%08x'%x for x in ents if x))
