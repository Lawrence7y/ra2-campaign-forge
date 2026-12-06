# -*- coding: utf-8 -*-
"""R227 m14：0x7c34b0（0x7c2bd2 调用的头解析器）完整体 + 工厂内所有 lea reg,[ebx+N] 及其后写入，
判定 VQA 对象 +0xee/+0xf0/+0xf2/+0xf3 是否存在别名写入。"""
import sys, re
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def dump(a,n,mark=()):
    for i in md.disasm(DATA[f2o(a):f2o(a)+n],a):
        print("  %s %08x %-8s %-34s %s"%('=>' if i.address in mark else '  ',i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("== A 0x7c34b0 完整（前 0x120 B）==")
dump(0x7c34b0,0x120)
print("\n== B 0x7c34b0 内所有以 ecx/esi 为基址的写 ==")
for i in md.disasm(DATA[f2o(0x7c34b0):f2o(0x7c34b0)+0x120],0x7c34b0):
    o=i.op_str
    if ', ' in o and i.mnemonic in ('mov','and','or','add','sub','inc','dec') and (o.split(', ')[0].startswith('byte ptr [e') or o.split(', ')[0].startswith('word ptr [e') or o.split(', ')[0].startswith('dword ptr [e')):
        print("  %08x %-8s %s"%(i.address,i.mnemonic,o))
print("\n== C 工厂内 lea reg,[ebx+N] ==")
A,B=0x7c2590,0x7c2c60
INS=[(i.address,i.size,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(DATA[f2o(A):f2o(B)],A)]
alias={}
for a,s,m,o,bs in INS:
    if m=='lea' and '[ebx + 0x' in o:
        reg=o.split(', ')[0]; off=int(o.split('[ebx + ')[1].rstrip(']'),16)
        alias[reg]=off
        print("  %08x lea %-4s = ebx+0x%x"%(a,reg,off))
print("\n== D 经别名的写入（disp 0..0x20）==")
for a,s,m,o,bs in INS:
    if ', ' not in o: continue
    dst=o.split(', ')[0]
    for reg,base in alias.items():
        if dst.startswith('byte ptr [%s]'%reg) or dst.startswith('word ptr [%s]'%reg) or dst.startswith('dword ptr [%s]'%reg):
            print("  %08x base=ebx+0x%x  %-8s %-32s %s"%(a,base,m,o,bs.hex()))
        m2=re.match(r'(byte|word|dword) ptr \[%s \+ (0x[0-9a-f]+)\]'%(reg,),dst)
        if m2:
            print("  %08x base=ebx+0x%x  %-8s %-32s %s"%(a,base+int(m2.group(2),16),m,o,bs.hex()))
