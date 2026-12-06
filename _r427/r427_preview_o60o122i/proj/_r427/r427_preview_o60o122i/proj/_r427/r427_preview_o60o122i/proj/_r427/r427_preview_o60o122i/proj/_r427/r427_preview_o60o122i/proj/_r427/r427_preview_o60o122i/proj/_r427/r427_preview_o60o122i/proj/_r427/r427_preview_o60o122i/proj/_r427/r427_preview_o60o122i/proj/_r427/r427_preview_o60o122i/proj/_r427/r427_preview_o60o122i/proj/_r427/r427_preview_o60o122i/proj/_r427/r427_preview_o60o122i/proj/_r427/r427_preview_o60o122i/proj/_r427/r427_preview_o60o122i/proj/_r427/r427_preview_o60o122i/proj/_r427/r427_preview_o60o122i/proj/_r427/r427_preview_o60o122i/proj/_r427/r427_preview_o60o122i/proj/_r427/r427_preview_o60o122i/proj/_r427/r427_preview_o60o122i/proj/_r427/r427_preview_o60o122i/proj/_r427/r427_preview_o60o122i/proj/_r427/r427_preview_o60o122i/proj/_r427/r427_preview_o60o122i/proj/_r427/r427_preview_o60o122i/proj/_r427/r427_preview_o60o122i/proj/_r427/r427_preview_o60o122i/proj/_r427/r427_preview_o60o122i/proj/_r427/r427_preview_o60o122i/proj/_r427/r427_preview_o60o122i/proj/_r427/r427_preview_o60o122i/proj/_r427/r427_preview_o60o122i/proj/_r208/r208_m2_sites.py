# -*- coding: utf-8 -*-
"""R208 m2：修正过滤（capstone 打印带空格）+ 站点所属函数体 + 0x7c2654 复制体全貌
正控：0x408095/0x6f07d9 必须命中；负控：'[esi + 0xf99]' 必不命中"""
import sys, struct, re, collections, bisect
from array import array
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
SEL=re.compile(r'\+\s*0xf[23]\]')
ENDF=b'\xcc'
starts=[]; sel=[]; calls=collections.defaultdict(list); tails=[]
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a)
    if SEL.search(ops): sel.append((a,sz,mn,ops))
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: calls[int(ops,16)].append(a)
        except ValueError: pass
    if mn.startswith('ret') or mn=='nop': tails.append(a)
del code
S=set(starts); sl=starts
print('INS',len(starts))
def prev(a):
    i=bisect.bisect_left(sl,a); return sl[i-1] if i>0 else None
print('\n=== 1) 站点面（修正过滤）%d ==='%len(sel))
for a,sz,mn,ops in sel:
    print(' %s sz%-2d %-14s %-32s prev=%s'%(hex(a),sz,mn,ops,hex(prev(a))))
print(' 正控 0x408095 命中=%s  负控 0xf99 命中=%s'%(any(x[0]==0x408095 for x in sel), any('0xf99]' in x[3] for x in sel)))
