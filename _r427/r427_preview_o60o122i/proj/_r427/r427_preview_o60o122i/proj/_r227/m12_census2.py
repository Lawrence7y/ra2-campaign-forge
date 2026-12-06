# -*- coding: utf-8 -*-
"""R227 m12：精确普查 —— 全 32 位基址寄存器下 +0xf2 / +0xf3 / +0x108 / +0x80 的访问，
写/读分类（按操作数位置），用于回答『谁写 VQA 对象 f2/f3』。"""
import sys, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
REG=r'(eax|ebx|ecx|edx|esi|edi|ebp)'
pat={off:re.compile(r'\[%s \+ 0x%x\]'%(REG,off)) for off in (0x80,0xf2,0xf3,0x108,0xee,0xf0,0xea)}
res=collections.defaultdict(list)
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
n=0
for i in md.disasm(code,TEXT_VA0):
    n+=1
    o=i.op_str
    if not o or '[' not in o: continue
    dst = o.split(', ')[0] if ', ' in o else o
    for off,rx in pat.items():
        m=rx.search(o)
        if m:
            W = (rx.search(dst) is not None) and dst!=o or (rx.search(dst) is not None and ',' not in o)
            W = rx.search(dst) is not None
            res[off].append((i.address,m.group(1),i.mnemonic,o,'W' if W else 'R'))
print("scan: %d insn, span [%08x,%08x)"%(n,TEXT_VA0,TEXT_VA1))
for off in (0xf2,0xf3,0x108,0xee,0xf0,0xea,0x80):
    v=res[off]; w=[x for x in v if x[4]=='W']
    print("\n== +0x%03x : %d 访问，其中写 %d =="%(off,len(v),len(w)))
    for a,b,mn,o,rw in v:
        print("   %s %08x base=%-4s %-7s %s"%(rw,a,b,mn,o))
