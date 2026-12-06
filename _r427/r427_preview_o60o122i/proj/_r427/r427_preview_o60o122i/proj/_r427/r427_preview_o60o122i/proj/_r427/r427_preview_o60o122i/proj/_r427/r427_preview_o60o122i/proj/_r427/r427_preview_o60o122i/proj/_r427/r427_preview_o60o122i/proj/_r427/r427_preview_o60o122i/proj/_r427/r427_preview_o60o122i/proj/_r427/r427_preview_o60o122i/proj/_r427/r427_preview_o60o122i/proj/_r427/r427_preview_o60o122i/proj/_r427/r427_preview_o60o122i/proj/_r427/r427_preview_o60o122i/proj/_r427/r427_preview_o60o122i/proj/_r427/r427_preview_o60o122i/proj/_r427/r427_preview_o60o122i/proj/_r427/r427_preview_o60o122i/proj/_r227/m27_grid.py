# -*- coding: utf-8 -*-
"""R227 m27：宏块网格三字段（obj+0x6c4/0x6c8/0x6cc）与头字段副本（obj+0x02/0x04/0x10）的读取者普查，
用于判定 +0xf2/+0xf3 的语义（块尺寸 vs 其它）。"""
import sys, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
REGS='eax|ebx|ecx|edx|esi|edi|ebp'
want=[0x6c4,0x6c8,0x6cc,0x02,0x04,0x10,0xee,0xf0]
pat={o:re.compile(r'\[(?:%s) \+ 0x%x\]'%(REGS,o)) for o in want}
res=collections.defaultdict(list)
for i in md.disasm(code,TEXT_VA0):
    o=i.op_str
    if not o or '[' not in o: continue
    dst=o.split(', ')[0] if ', ' in o else ''
    for off,rx in pat.items():
        if rx.search(o):
            res[off].append((i.address,i.mnemonic,o,'W' if rx.search(dst) else 'R'))
for off in want:
    v=res[off]
    print("\n== +0x%03x : %d 处（写 %d）=="%(off,len(v),len([x for x in v if x[3]=='W'])))
    for a,m,o,rw in v[:16]:
        print("   %s %08x %-8s %s"%(rw,a,m,o))
