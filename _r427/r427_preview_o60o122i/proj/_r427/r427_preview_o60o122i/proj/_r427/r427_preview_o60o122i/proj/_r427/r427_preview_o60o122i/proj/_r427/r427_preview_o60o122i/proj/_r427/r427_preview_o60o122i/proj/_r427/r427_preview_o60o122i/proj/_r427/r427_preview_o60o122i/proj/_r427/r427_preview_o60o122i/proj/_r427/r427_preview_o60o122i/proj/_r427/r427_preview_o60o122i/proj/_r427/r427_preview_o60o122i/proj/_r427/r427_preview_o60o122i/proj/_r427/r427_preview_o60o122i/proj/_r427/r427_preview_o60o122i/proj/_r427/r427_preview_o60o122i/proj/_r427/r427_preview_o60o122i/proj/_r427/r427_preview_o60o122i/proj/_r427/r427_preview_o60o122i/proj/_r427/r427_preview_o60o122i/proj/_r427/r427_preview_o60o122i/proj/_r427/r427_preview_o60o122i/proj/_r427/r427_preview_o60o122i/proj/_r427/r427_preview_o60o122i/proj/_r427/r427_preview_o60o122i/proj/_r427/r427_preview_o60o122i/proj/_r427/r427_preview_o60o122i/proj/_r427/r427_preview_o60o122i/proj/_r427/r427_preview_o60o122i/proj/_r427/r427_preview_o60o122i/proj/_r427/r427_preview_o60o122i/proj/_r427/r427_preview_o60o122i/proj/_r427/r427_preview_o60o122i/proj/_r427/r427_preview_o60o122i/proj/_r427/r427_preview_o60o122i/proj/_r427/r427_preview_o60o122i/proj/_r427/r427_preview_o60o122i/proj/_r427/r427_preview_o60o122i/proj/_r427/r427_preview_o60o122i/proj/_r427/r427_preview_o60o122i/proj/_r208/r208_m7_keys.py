# -*- coding: utf-8 -*-
"""R208 m7：C/D 两函数引用的全部 .rdata 格式串（持久化键名）+ 双字节键拼装 + 0x410800 体"""
import sys, struct, re
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=160):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[];szs=[]
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
del code
IDX={a:i for i,a in enumerate(starts)}
GC=Cs(CS_ARCH_X86,CS_MODE_32)
def ins(a):
    sz=szs[IDX[a]]; g=list(GC.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a))[0]; return g.mnemonic,g.op_str
def rng(a,b):
    i=IDX[a]; j=IDX[b]; out=[]
    for k in range(i,j):
        x=starts[k]; out.append((x,)+ins(x))
    return out
print('=== C 0x6f1357 与 D 0x6f1595 引用的字符串字面量 ===')
from lib_pe import sec_of
for fn,(s,e) in {'C':(0x6f1357,0x6f1542),'D':(0x6f1595,0x6f1861)}.items():
    print('\n#### %s'%fn)
    for a,mn,ops in rng(s,e):
        if mn=='push' and ops.startswith('0x'):
            v=int(ops,16)
            if sec_of(v) in ('.rdata','.data'):
                b=cstr(v,80)
                if all(32<=c<127 or c in (9,10,13) for c in b) and len(b)>0:
                    print('   %s push %s -> %r'%(hex(a),ops,b))
