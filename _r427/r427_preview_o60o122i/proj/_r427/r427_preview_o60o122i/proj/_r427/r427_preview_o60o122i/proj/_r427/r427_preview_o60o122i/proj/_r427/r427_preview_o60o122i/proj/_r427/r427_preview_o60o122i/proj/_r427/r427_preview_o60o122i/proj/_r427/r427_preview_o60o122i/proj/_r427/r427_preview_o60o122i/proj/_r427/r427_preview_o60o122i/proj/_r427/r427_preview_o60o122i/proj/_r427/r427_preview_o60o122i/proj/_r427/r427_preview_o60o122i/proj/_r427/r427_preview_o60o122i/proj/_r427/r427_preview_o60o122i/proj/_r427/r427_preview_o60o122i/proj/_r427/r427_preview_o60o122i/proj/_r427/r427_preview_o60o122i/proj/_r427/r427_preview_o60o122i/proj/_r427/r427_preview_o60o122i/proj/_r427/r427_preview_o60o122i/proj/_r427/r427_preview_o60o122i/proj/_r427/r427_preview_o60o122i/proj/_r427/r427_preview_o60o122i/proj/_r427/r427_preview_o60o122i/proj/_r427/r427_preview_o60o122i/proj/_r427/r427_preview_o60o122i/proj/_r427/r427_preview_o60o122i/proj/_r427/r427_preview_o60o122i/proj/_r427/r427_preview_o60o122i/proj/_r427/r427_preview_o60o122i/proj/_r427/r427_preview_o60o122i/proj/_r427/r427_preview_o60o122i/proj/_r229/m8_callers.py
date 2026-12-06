# -*- coding: utf-8 -*-
"""R229 m8：0x408080 三调用者的完整上下文 + ecx 来源 + 常量串；0x4dc760 三调用者 ecx 来源"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
def show(lo,hi,label):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-32s %s"%(i.address,i.op_str,i.mnemonic))
for lo,hi,lab in [(0x75230a,0x752340,'caller A 0x75230a'),(0x752af5,0x752b40,'caller B 0x752af5')]:
    show(lo,hi,lab)
print("\n--- caller C 0x720590 尾部（0x72072x..0x720770）---")
show(0x720700,0x720770,'0x720700')
print("\n--- 0x4dc760 调用者前 12 条 ---")
for c in (0x42b50e,0x42bec3,0x42c2ba):
    show(c-0x40,c+0x10,'around %s'%hex(c))
