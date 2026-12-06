# -*- coding: utf-8 -*-
"""R227 m26：0x7f6bf4 vftable 与 0x7ed9bc 第二接口表的段归属、连续 .text 项区间、前 12 项、写入点。"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
print("== A 0x7f6bf4 / 0x7ed9bc 段归属 ==")
for v in (0x7f6bf4,0x7ed9bc,0x7f47d0):
    print("  %08x sec=%s"%(v,sec_of(v)))
def span(v):
    lo=v; hi=v
    while True:
        pv=struct.unpack('<I',DATA[f2o(lo-4):f2o(lo)])[0]
        if TEXT_VA0<=pv<TEXT_VA1: lo-=4
        else: break
    while True:
        nv=struct.unpack('<I',DATA[f2o(hi+4):f2o(hi)+4] if False else DATA[f2o(hi+4):f2o(hi+8)])[0]
        if TEXT_VA0<=nv<TEXT_VA1: hi+=4
        else: break
    return lo,hi,(hi-lo)//4+1
print("\n== B 连续 .text 指针区间 ==")
for v in (0x7f6bf4,0x7ed9bc,0x7f47d0):
    lo,hi,n=span(v)
    print("  %08x -> 区间 [%08x,%08x] 项数 %d ; 该表 0x7f6bf4 索引 = %d"%(v,lo,hi,n,(0x7f6bf4-lo)//4))
    for k in range(min(n,12)):
        t=struct.unpack('<I',DATA[f2o(lo)+4*k:f2o(lo)+4*k+4])[0]
        print("     [%2d] %08x sec=%s"%(k,t,sec_of(t)))
print("\n== C imm32 写入点（mov dword ptr [reg], imm）==")
import re
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
for tgt in (0x7f6bf4,0x7ed9bc,0x7f47d0):
    hits=[]
    for i in md.disasm(code,TEXT_VA0):
        if i.mnemonic=='mov' and i.op_str.endswith(', 0x%x'%tgt) and i.op_str.startswith('dword ptr ['):
            hits.append((i.address,i.op_str))
    print("  %08x : %d 处"%(tgt,len(hits)))
    for a,o in hits[:12]: print("      %08x %s"%(a,o))
print("\n== D 0x7f6bf4 表内是否含 0x7c2590 / 0x7be940 等 ==")
lo,hi,n=span(0x7f6bf4)
vals=[struct.unpack('<I',DATA[f2o(lo)+4*k:f2o(lo)+4*k+4])[0] for k in range(n)]
for t in (0x7c2590,0x7be940,0x7bea40,0x7bf0b0,0x7bf140,0x7bf190,0x7be670,0x7c2d00,0x7c3750):
    print("   %08x in table: %s"%(t, t in vals))
lo2,hi2,n2=span(0x7ed9bc)
vals2=[struct.unpack('<I',DATA[f2o(lo2)+4*k:f2o(lo2)+4*k+4])[0] for k in range(n2)]
print("\n== E 0x7ed9bc 表（%d 项）是否含关键目标 =="%n2)
for t in (0x7be940,0x7bea40,0x7bf0b0,0x7bf140,0x7bf190,0x7c2590):
    print("   %08x in table: %s"%(t, t in vals2))
