# -*- coding: utf-8 -*-
"""R227 m21：主会话复算 exec #600 的分支结论（§2.12 规则 D）：
A 0x7be940 的两个调用点归属（0x7bf112 ∈ 0x7bf0b0 ; 0x7bf15f ∈ 0x7bf140）
B 四个槽目标 0x7bea40/0x7bf140/0x7bf0b0/0x7bf190 各自是否含 0x7be940 调用
C 0x7bf0b0 与 0x7bf190 的首差字节 +0x5f
D 0x7bf190 是否真的整段不调 0x7be940"""
import sys, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
R=[]
def chk(n,c,d=None):
    R.append((n,bool(c))); print("  %s %-70s %s"%('PASS' if c else 'FAIL',n,'' if d is None else str(d)[:130]))
print("== A 0x7be940 全部 call 站点 ==")
C=[(a) for a,sz,mn,ops in INS if mn=='call' and ops=='0x7be940']
print("   ",['%08x'%x for x in C])
chk("A1 0x7be940 call 站点恰 2 = 0x7bf112 / 0x7bf15f", C==[0x7bf112,0x7bf15f], ['%08x'%x for x in C])
chk("A2 0x7bf112 落在 0x7bf0b0 体内（0x7bf0b0..0x7bf13f）", 0x7bf0b0<=0x7bf112<0x7bf140)
chk("A3 0x7bf15f 落在 0x7bf140 体内（0x7bf140..0x7bf18f），不在 0x7bf190 体内", 0x7bf140<=0x7bf15f<0x7bf190)
print("\n== B 四个槽目标体内的 0x7be940 调用 ==")
for a0,a1,name in ((0x7bea40,0x7bea80,'0x7bea40(77c,bit0=0)'),(0x7bf140,0x7bf190,'0x7bf140(77c,bit0=1)'),
                   (0x7bf0b0,0x7bf140,'0x7bf0b0(780,bit0=0)'),(0x7bf190,0x7bf230,'0x7bf190(780,bit0=1)'),
                   (0x7bf230,0x7bf240,'0x7bf230(占位)')):
    n=[a for a in C if a0<=a<a1]
    print("   %-24s 调用数=%d %s"%(name,len(n),['%08x'%x for x in n]))
chk("B1 每对包装恰一侧调用 0x7be940：(bit0=0)=0x7bf0b0、(bit0=1)=0x7bf140",
    0x7bf112 in C and 0x7bf15f in C and not any(0x7bea40<=a<0x7bea80 for a in C) and not any(0x7bf190<=a<0x7bf230 for a in C))
print("\n== C 0x7bf0b0 vs 0x7bf190 首差 ==")
a=DATA[f2o(0x7bf0b0):f2o(0x7bf0b0)+200]; b=DATA[f2o(0x7bf190):f2o(0x7bf190)+200]
d=[k for k in range(min(len(a),len(b))) if a[k]!=b[k]]
chk("C1 首差字节 +0x5f", d and d[0]==0x5f, hex(d[0]) if d else None)
print("     A[:0x70]=%s"%a[:0x70].hex())
print("     B[:0x70]=%s"%b[:0x70].hex())
print("\n== D 0x7bf190 完整体 ==")
for i in md.disasm(DATA[f2o(0x7bf190):f2o(0x7bf230)],0x7bf190):
    print("   %08x %-8s %-32s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("\n== E 0x7bf0b0 完整体 ==")
for i in md.disasm(DATA[f2o(0x7bf0b0):f2o(0x7bf140)],0x7bf0b0):
    print("   %08x %-8s %-32s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
