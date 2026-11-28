# -*- coding: utf-8 -*-
"""R228 m2：0x7ed9bc 所在 .rdata 连续 .text 指针区边界 + 0x7ed480 基类表 + 0x7ed9bc 的 5 个 .text 引用点"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I', DATA, f2o(a))[0]
def istext(v): return sec_of(v)=='.text'

print("== A 0x7ed9bc 所在连续 .text 指针区 ==")
lo=0x7ed9bc
while istext(dwh(lo-4)): lo-=4
hi=0x7ed9bc
while istext(dwh(hi)): hi+=4
print("  区 = [%08x, %08x)  共 %d 项" % (lo,hi,(hi-lo)//4))
for a in range(lo,hi,4): print("    %08x = %08x" % (a,dwh(a)))
print("  前缀 %08x = %08x (%s)" % (lo-4,dwh(lo-4),sec_of(dwh(lo-4))))
print("  后缀 %08x = %08x (%s)" % (hi,dwh(hi),sec_of(dwh(hi))))

print("\n== B 0x7ed480 区 ==")
lo2=0x7ed480
while istext(dwh(lo2-4)): lo2-=4
hi2=0x7ed480
while istext(dwh(hi2)): hi2+=4
print("  区 = [%08x, %08x)  共 %d 项" % (lo2,hi2,(hi2-lo2)//4))
for a in range(lo2,hi2,4): print("    %08x = %08x" % (a,dwh(a)))
print("  前缀 %08x = %08x (%s) 后缀 %08x = %08x (%s)" % (lo2-4,dwh(lo2-4),sec_of(dwh(lo2-4)),hi2,dwh(hi2),sec_of(dwh(hi2))))

md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDRV=[i[0] for i in INS]
def detail(a,n=10):
    o=f2o(a); out=[]
    for i in md.disasm(DATA[o:o+64], a):
        out.append("%08x %-8s %s"%(i.address,i.mnemonic,i.op_str))
        if len(out)>=n: break
    return out

print("\n== C 全部含立即数 0x7ed9bc 的指令（.text）==")
pat=struct.pack('<I',0x7ed9bc)
o=f2o(TEXT_VA0); blob=DATA[o:o+(TEXT_VA1-TEXT_VA0)]
pos=[]; st=0
while True:
    k=blob.find(pat,st)
    if k<0: break
    pos.append(k); st=k+1
print("  原始字节出现 %d 次" % len(pos))
for k in pos:
    va=TEXT_VA0+k
    j=bisect.bisect_right(ADDRV,va)-1
    print("  --- 命中 %08x (文件内 %08x) 最近指令起点 %08x mn=%s" % (va, o+k, INS[j][0], INS[j][2]))
    for l in detail(INS[j][0]): print("      "+l)
