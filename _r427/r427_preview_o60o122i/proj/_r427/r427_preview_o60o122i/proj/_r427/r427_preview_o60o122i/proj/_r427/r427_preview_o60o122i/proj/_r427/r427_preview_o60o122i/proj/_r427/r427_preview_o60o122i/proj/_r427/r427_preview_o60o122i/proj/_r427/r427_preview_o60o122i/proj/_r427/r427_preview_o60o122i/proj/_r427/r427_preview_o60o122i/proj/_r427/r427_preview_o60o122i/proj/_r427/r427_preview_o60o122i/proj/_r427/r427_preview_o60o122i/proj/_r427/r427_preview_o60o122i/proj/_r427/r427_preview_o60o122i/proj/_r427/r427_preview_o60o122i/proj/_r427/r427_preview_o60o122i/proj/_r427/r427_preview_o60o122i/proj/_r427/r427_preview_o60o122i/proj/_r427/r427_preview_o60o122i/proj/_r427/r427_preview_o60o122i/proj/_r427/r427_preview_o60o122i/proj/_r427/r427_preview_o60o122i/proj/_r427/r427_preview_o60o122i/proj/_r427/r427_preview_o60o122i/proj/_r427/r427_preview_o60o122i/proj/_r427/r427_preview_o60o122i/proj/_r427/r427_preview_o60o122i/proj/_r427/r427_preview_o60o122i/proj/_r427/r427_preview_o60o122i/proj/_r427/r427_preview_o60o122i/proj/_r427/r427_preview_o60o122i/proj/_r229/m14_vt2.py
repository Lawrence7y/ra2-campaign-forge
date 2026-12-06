# -*- coding: utf-8 -*-
"""R229 m14：0x4079c0/0x407a30/0x407a60 是否 vftable（放宽 COL 判据）+ 0x407860 完整体尾部"""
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
def col_desc(a):
    k=IDX.get(a)
    return None
print("### 0x4079c0 / 0x407a30 / 0x407a60 / 0x4079bc 等")
for v in (0x4079c0,0x407a30,0x407a60,0x4079bc,0x407a2c,0x407a5c,0x4079b8):
    print("  %s: dword=%s next=%s 段=%s"%(hex(v),hex(dwh(v)),hex(dwh(v+4)),sec_of(v)))
print("\n### 逐字节 0x4079a0..0x407ac0（十六进制 + 反汇编）")
for i in md.disasm(byt(0x407860,0x260),0x407860):
    print("   %08x  %-34s %s"%(i.address,i.op_str,i.mnemonic))
