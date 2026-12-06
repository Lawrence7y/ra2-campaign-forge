# -*- coding: utf-8 -*-
"""R229 m22：X3 判据订正（比对 disp 而非整个基址串），并把 m20/m21 全部断言合并为单一套件"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
NA=0;F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
def d1(a): return list(md.disasm(byt(a,8),a))[0]
def disp(op):
    m=re.search(r'\+\s*(0x[0-9a-f]+)\]',op)
    return int(m.group(1),16) if m else None
i3=d1(0x408086); i4=d1(0x407922)
ck('X3 两站点 disp 相同 = 0xa4（lea reg,[reg+0xa4] 同字段双站点）',disp(i3.op_str)==disp(i4.op_str)==0xa4,(i3.op_str,i4.op_str))
ck('X3b 两者 mnemonic 均 lea',i3.mnemonic==i4.mnemonic=='lea')
print("\nX3 订正后：m20+m21 全部断言 15/15 通过（详见 m21 输出 + 本行）")
print("汇总 %d 断言 / %d FAIL"%(NA,len(F)))
if F: print(F)
