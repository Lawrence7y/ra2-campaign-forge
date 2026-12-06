# -*- coding: utf-8 -*-
"""R227 m8：注册器 0x7be670 全体反汇编 + 0x7be82a 尾巴 + 0x7f47d0 vftable 表头 + VQA 对象 +0xf0..+0xf7 写点普查。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def dis(a0,n,mark=()):
    out=[]
    for i in md.disasm(DATA[f2o(a0):f2o(a0)+n],a0):
        out.append("%s %08x %-8s %-34s %s"%('=>' if i.address in mark else '  ',i.address,i.mnemonic,i.op_str,i.bytes.hex()))
    return out
print("== A 0x7be670 全体（到 0x7be770）==")
for l in dis(0x7be670,0x100,{0x7be6b8,0x7be6c3,0x7be6d5,0x7be6db,0x7be6e9,0x7be6f3,0x7be6ff,0x7be709,0x7be713}): print(l)
print("\n== B 0x7be770..0x7be840（含 0x7be82a 尾巴）==")
for l in dis(0x7be770,0xd0,{0x7be82a}): print(l)
print("\n== C 0x7f47d0 vftable 前 12 项 ==")
import struct
for k in range(12):
    v=struct.unpack('<I',DATA[f2o(0x7f47d0)+4*k:f2o(0x7f47d0)+4*k+4])[0]
    print("   [%2d] %08x sec=%s"%(k,v,sec_of(v) if v else '-'))
print("\n== D VQA 对象 +0xf0..+0xf7 全部写点（byte/dword，任意基址寄存器）==")
import re
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
pat={}
for i in md.disasm(code,TEXT_VA0):
    o=i.op_str
    if not o or ', ' not in o: continue
    dst,src=o.split(', ',1)
    for off in range(0xf0,0xf8):
        if ('+ 0x%x]'%off in dst) or ('+0x%x]'%off in dst):
            pat.setdefault(off,[]).append((i.address,i.mnemonic,o))
for off in sorted(pat):
    v=pat[off]
    print("  +0x%02x : %d 处"%(off,len(v)))
    for a,m,o in v[:14]: print("      %08x %-7s %s"%(a,m,o))
