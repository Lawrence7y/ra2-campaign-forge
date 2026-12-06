# -*- coding: utf-8 -*-
"""R227 m13：VQA 容器 0x7dc 对象（ebx）在工厂内被写到的全部偏移；
并核 [ebx+0xee/0xf0/0xf2/0xf3] 是否有任何写入（判定 0x7be670 的 idiv 除数为 0 风险）。"""
import sys, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
A,B=0x7c2590,0x7c2c60
INS=[(i.address,i.size,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(DATA[f2o(A):f2o(B)],A)]
print("== A 工厂内所有以 ebx 为基址的内存写 ==")
rx=re.compile(r'\[ebx(?: \+ (0x[0-9a-f]+))?\]')
off=set(); rows=[]
for a,s,m,o,bs in INS:
    if ', ' not in o: continue
    dst=o.split(', ')[0]
    if m in ('push','pop','cmp','test','call','jmp','je','jne','jl','jg','jle','jge','jb','ja','ret'): continue
    mm=rx.search(dst)
    if mm:
        v=int(mm.group(1),16) if mm.group(1) else 0
        rows.append((a,m,o,v,bs.hex())); off.add(v)
for a,m,o,v,bs in rows:
    print("  %08x obj+0x%03x %-8s %-34s %s"%(a,v,m,o,bs))
print("  不同偏移数=%d 最大=0x%x"%(len(off),max(off) if off else 0))
print("\n== B 关键四个字段 (0xee/0xf0/0xf2/0xf3) 写入次数 ==")
for t in (0xee,0xf0,0xf2,0xf3):
    c=[r for r in rows if r[3]==t]
    print("  +0x%03x : %d %s"%(t,len(c),['%08x'%r[0] for r in c]))
print("\n== C 全长 .text 中写 [reg+0xf0..0xf7] 的指令（byte width，任意基址）==")
code=DATA[f2o(0x401000):f2o(0x401000)+(0x7e038d-0x401000)]
cnt=0
for i in md.disasm(code,0x401000):
    o=i.op_str
    if ', ' not in o: continue
    dst=o.split(', ')[0]
    for t in range(0xf0,0xf8):
        if '[%s + 0x%x]'%('ebx',t) in dst or '[esi + 0x%x]'%t in dst:
            print("  %08x %-8s %s"%(i.address,i.mnemonic,o)); cnt+=1
print("  count=%d"%cnt)
