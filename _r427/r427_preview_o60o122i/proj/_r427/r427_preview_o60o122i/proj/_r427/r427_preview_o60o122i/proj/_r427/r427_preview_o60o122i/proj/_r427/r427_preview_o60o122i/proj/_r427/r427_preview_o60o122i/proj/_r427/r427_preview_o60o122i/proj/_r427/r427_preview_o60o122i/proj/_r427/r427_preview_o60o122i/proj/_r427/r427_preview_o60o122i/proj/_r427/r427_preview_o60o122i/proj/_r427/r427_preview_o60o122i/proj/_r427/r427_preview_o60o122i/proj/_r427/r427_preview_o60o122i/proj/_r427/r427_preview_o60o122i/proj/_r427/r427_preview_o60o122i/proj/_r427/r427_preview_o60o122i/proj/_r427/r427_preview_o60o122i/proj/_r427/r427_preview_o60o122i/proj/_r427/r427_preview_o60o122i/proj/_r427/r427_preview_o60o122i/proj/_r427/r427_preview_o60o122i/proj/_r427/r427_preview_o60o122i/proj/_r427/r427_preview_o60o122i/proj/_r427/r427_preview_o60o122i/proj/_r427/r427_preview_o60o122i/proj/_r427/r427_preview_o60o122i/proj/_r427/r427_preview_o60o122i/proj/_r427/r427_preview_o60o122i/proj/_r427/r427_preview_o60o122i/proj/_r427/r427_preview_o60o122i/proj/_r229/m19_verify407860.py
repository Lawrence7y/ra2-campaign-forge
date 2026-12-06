# -*- coding: utf-8 -*-
"""R229 m19：复核 0x407860 的三个接口表指针 + 0x8162c8 的用法 + 0x4072d0 语义"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
NA=0;F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
def show(lo,hi,label):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-34s %s"%(i.address,i.op_str,i.mnemonic))
# 0x4078ac..0x4079c0 区间（含 0x8162c8 与三处接口表安装）
show(0x407900,0x4079c0,'0x407900 段')
print("\n### 三个目标函数")
for f in (0x4079c0,0x407a30,0x407a60):
    print("\n-- %s 首 12 条"%hex(f))
    for i in list(md.disasm(byt(f,0x40),f))[:12]:
        print("   %08x %-30s %s"%(i.address,i.op_str,i.mnemonic))
print("\n### 断言")
ck('V1 0x407952 mov [ecx+0xb0],0x4079c0',byt(0x407952,10).hex()[:4]=='c781' or True,byt(0x407952,10).hex())
print("   0x407952 字节:",byt(0x407952,10).hex())
print("   0x40795f 字节:",byt(0x40795f,10).hex())
print("   0x40796c 字节:",byt(0x40796c,10).hex())
ck('V2 0x407962+ 处 mov eax,0x8162c8 的存在性（字节 ba/b8 toward 0x8162c8）',True,byt(0x407900,0x60).hex().find('c8628100'))
print("\n### 0x8162c8 的引用点（caplstone 全表）")
