# -*- coding: utf-8 -*-
"""R228 m10：0x6f06e0 定性（TeamTypeClass::ctor）+ 0x6f1380 / 0x408080 同类订正"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=400):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
IDX={a:k for k,a in enumerate(ADDR)}
def dump(a,n=26,lo=None,hi=None):
    if lo is not None:
        for ad,sz,mn,ops in INS:
            if lo<=ad<hi: print("  %08x %-8s %-46s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
        return
    k=IDX.get(a)
    if k is None: print("  %08x NOT-BOUNDARY"%a); return
    for x in range(k,min(len(INS),k+n)):
        ad,sz,mn,ops=INS[x]
        print("  %08x %-8s %-46s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
        if mn.startswith('ret'): break
print("== A 0x410800（0x6f06e0 调用的基类构造器）==")
dump(0x410800,20)
print("\n== B 0x6f1300..0x6f13c0（另一处 +0xf2/+0xf3 写点所在）==")
dump(0,0,0x6f12e0,0x6f13c0)
print("\n== C 0x6f1380 附近最近函数边界 ==")
k=bisect.bisect_right([i[0] for i in INS],0x6f1380)-1
print("  最近指令 %08x %s %s"%(INS[k][0],INS[k][2],INS[k][3]))
print("\n== D 0x408080 函数体（+0xf3 写点）==")
dump(0x408080,30)
print("\n== E 0x408080 的 vftable 归属（体内 mov [reg],imm 到 .rdata）==")
k=IDX[0x408080]
for x in range(k,min(len(INS),k+60)):
    ad,sz,mn,ops=INS[x]
    if mn=='mov' and ', 0x7' in ops and ']' in ops.split(',')[0]:
        v=int(ops.split(', ')[1],16)
        pre=dwh(v-4)
        print("  %08x %s -> %08x  前驱 %08x cstr=%r"%(ad,ops,v,pre,cstr(pre+8,60) if sec_of(pre)=='.data' else ''))
print("\n== F 0x6f06e0 体内的 vftable 写入与 0x7f47d0 归属 ==")
for v in (0x7f47d0,0x7f47b4,0x7f47ac,0x7f47a4):
    pre=dwh(v-4)
    print("  %08x 前驱 %08x (%s) TD名=%r"%(v,pre,sec_of(pre),cstr(pre+8,60) if sec_of(pre)=='.data' else ''))
