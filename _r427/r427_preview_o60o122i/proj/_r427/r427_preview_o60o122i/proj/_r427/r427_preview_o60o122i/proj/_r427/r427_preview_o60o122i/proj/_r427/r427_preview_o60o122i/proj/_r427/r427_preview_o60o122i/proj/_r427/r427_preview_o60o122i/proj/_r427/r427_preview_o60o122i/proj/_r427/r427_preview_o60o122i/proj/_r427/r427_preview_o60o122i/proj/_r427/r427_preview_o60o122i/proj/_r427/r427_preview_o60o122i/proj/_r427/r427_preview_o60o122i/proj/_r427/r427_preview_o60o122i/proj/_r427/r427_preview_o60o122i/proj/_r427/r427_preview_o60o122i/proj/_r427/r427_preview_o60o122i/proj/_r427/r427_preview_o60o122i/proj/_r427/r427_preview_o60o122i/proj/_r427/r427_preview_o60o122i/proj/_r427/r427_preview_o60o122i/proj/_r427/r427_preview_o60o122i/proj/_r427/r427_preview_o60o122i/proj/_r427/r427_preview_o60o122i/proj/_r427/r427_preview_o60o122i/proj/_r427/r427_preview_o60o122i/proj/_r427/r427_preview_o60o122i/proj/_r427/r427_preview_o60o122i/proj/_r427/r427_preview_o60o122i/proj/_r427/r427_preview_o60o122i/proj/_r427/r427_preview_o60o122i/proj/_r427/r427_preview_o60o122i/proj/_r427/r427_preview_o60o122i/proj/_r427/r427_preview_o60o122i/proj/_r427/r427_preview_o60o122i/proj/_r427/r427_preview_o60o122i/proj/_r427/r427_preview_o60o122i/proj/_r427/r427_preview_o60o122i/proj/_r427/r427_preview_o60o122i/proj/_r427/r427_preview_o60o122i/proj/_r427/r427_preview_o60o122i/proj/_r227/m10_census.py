# -*- coding: utf-8 -*-
"""R227 m10：全基址寄存器的 +0xf2/+0xf3 访问普查（对齐口径），并按基址分组；
同时对 0xf0..0xf7 全窗口普查，判定「谁写 0x7dc 对象的 f2/f3」。"""
import sys, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
pat=re.compile(r'\[(e[a-z]{2}) \+ (0x[0-9a-f]+)\]')
rows=[]
for i in md.disasm(code,TEXT_VA0):
    o=i.op_str
    m=pat.search(o)
    if not m: continue
    base=m.group(1); off=int(m.group(2),16)
    if off in (0xf2,0xf3,0xf0,0xf1,0xf4,0xf5,0xf6,0xf7):
        dst = o.split(', ')[0] if ', ' in o else o
        rows.append((i.address,base,off,i.mnemonic,o, dst.startswith('byte ptr [') or dst.startswith('word') or dst.startswith('dword')))
print("== 全基址 +0xf0..+0xf7 访问（对齐口径）共 %d 条 =="%len(rows))
g=collections.defaultdict(list)
for a,b,o,mn,ops,isw in rows: g[b].append((a,o,mn,o==0x0))
for b in sorted(g):
    print("  base=%-4s %d 条"%(b,len(g[b])))
    for a,o,mn,_ in g[b][:20]:
        print("      %08x %-8s %s"%(a,mn,o))
print("\n== 只看 +0xf2 / +0xf3 ==")
for a,b,o,mn,ops,isw in rows:
    if o in (0xf2,0xf3):
        w = 'W' if (', ' in ops and ops.split(', ')[0].startswith('byte ptr')) else 'R'
        print("  %s %08x base=%-4s off=0x%02x %-7s %s"%(w,a,b,o,mn,ops))
