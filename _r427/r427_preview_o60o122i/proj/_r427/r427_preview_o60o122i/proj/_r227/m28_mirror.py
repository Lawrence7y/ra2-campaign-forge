# -*- coding: utf-8 -*-
"""R227 m28：三处镜像的网格算 —— 0x7be670（注册器）/ 0x7bd6bb / 0x7bda4a，
比对是否同一 (word[+0xee]/byte[+0xf2], word[+0xf0]/byte[+0xf3]) 三元组。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
def win(a0,a1,marks=()):
    for a,sz,mn,ops in INS:
        if a0<=a<a1:
            print("  %s %08x %-8s %-32s %s"%('=>' if a in marks else '  ',a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("== A 0x7bd690..0x7bd6e0（0x7bd6bb/0x7bd6c6 读）==")
win(0x7bd690,0x7bd6e0,{0x7bd6bb,0x7bd6c6})
print("\n== B 0x7bda20..0x7bda70（0x7bda41 word+0xee / 0x7bda4a f2 / 0x7bda55 f3）==")
win(0x7bda20,0x7bda70,{0x7bda41,0x7bda4a,0x7bda55})
print("\n== C 三处 (ee,f0,f2,f3) 组合判定 ==")
combos={}
for a,sz,mn,ops in INS:
    if 0x7bd680<=a<0x7bd700 or 0x7bda20<=a<0x7bda80 or 0x7be670<=a<0x7be6c8:
        for off in (0xee,0xf0,0xf2,0xf3):
            if '+ 0x%x]'%off in ops:
                combos.setdefault(off,[]).append((a,mn,ops))
for off in (0xee,0xf0,0xf2,0xf3):
    print("  +0x%02x %s"%(off,['%08x:%s'%(a,o) for a,m,o in combos.get(off,[])]))
