# -*- coding: utf-8 -*-
"""R208 m1 侦察（内存精简版）：只保留指令起点数组 + 命中项，不保留 140 万条指令元组"""
import sys, struct, collections
from array import array
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=array('I'); szs=array('B')
hits=[]                       # (+0xf2]/+0xf3] 命中)
CALLS=collections.defaultdict(list)   # 直接 call/jmp 目标 -> 源列表
CFLOW=[]                      # (addr, mnem, op) 仅 call/jmp/ret/nop/jcc
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if '+0xf2]' in ops or '+0xf3]' in ops: hits.append((a,sz,mn,ops))
    if mn in ('call','jmp'):
        CFLOW.append((a,mn,ops))
        if ops.startswith('0x'):
            try: CALLS[int(ops,16)].append(a)
            except ValueError: pass
    elif mn.startswith('ret') or mn=='nop':
        CFLOW.append((a,mn,ops))
del code
print('INS',len(starts),'text',hex(TEXT_VA0),hex(TEXT_VA1))
S=set(starts)
import bisect
sl=list(starts)
def prev_ins(a):
    i=bisect.bisect_left(sl,a)
    return sl[i-1] if i>0 else None
print('\n=== 1) 线性口径含 +0xf2]/+0xf3] 的指令 (%d) ==='%len(hits))
for a,sz,mn,ops in hits:
    p=prev_ins(a)
    print(' %s sz%-2d %-16s %-34s | prev %s'%(hex(a),sz,mn,ops,hex(p) if p else '-'))
print('\n=== 2) 候选站点起点判定 ===')
for cand in (0x408092,0x408095,0x6f07d9):
    print(' %s in STARTS=%s  prev8=%s  cur16=%s'%(hex(cand),cand in S,byt(cand-8,8).hex(),byt(cand,16).hex()))
print('\n=== 3) 0x4080xx 原始 96B ===')
print(' ',byt(0x408040,96).hex())
print('\n=== 4) 0x6f0790 原始 96B ===')
print(' ',byt(0x6f0790,96).hex())
print('\n=== 5) 0x7c2640 原始 48B ===')
print(' ',byt(0x7c2640,48).hex())
