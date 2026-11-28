# -*- coding: utf-8 -*-
"""R228 m16：TeamTypeClass INI 读函数 0x6f108a 的字面量（键名/节名）+ 0x5276d0/0x5295f0 getter 形态"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(0x812000-0x400000)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
print("== A 0x6f108a 体内 push 的立即数（键名/节名）==")
k=IDX[0x6f108a]
for x in range(k,len(INS)):
    ad,sz,mn,ops=INS[x]
    if ad>=0x6f1542: break
    if mn=='push' and ops.startswith('0x') and int(ops,16)>0x7e0000:
        v=int(ops,16)
        s=cstr(v,80)
        print("  %08x push %s  sec=%s  %r"%(ad,ops,sec_of(v),s))
print("\n== B getter 0x5276d0 ==")
k=IDX[0x5276d0]
for x in range(k,min(len(INS),k+14)):
    ad,sz,mn,ops=INS[x]
    print("  %08x %-8s %s"%(ad,mn,ops))
    if mn.startswith('ret'): break
print("\n== C getter 0x5295f0 ==")
k=IDX[0x5295f0]
for x in range(k,min(len(INS),k+14)):
    ad,sz,mn,ops=INS[x]
    print("  %08x %-8s %s"%(ad,mn,ops))
    if mn.startswith('ret'): break
print("\n== D 0x6f1542 函数体（只读 f2/f3）==")
k=IDX[0x6f1542]
for x in range(k,min(len(INS),k+120)):
    ad,sz,mn,ops=INS[x]
    if ad>=0x6f1861: break
    print("  %08x %-8s %-42s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
