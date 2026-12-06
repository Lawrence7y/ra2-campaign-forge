# -*- coding: utf-8 -*-
"""R227 m1 侦察：VA/RVA 约定校正 + obj+0xf2/0xf3 指令对齐全站点普查。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import pe, DATA, f2o, sec_of, SECS, IMAGEBASE, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32); md.skipdata = True
print("== SEC ==")
for n,va,vs,raw,rs in SECS:
    print("  %-8s rva=%08x va=%08x vs=%08x raw=%08x rs=%08x" % (n,va,va+IMAGEBASE,vs,raw,rs))
print("  .text VA span [%08x,%08x) len=%d  sha-src=ra2bench/gamemd.exe" % (TEXT_VA0,TEXT_VA1,TEXT_VA1-TEXT_VA0))
code = DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
hits=[]
n=0
for a,sz,mn,ops in md.disasm_lite(code, TEXT_VA0):
    n+=1
    if '[esi + 0xf2]' in ops or '[esi + 0xf3]' in ops or '[ecx + 0xf2]' in ops or '[ecx + 0xf3]' in ops \
       or '[esi+0xf2]' in ops or '[esi+0xf3]' in ops or '[ecx+0xf2]' in ops or '[ecx+0xf3]' in ops:
        hits.append((a,sz,mn,ops))
print("\n== insn count = %d ; esi/ecx+0xf2|f3 sites = %d ==" % (n,len(hits)))
for a,sz,mn,ops in hits:
    tag='W' if mn in ('mov','or','and','xor','inc','dec','add','sub') and ops.startswith('byte ptr') and ', ' in ops and ops.split(', ')[-1] in ('bl','al','cl','dl','dh','ch','1','0','8','0x10','ah') else 'R'
    print("  %08x %-6s %-28s %s" % (a,mn,ops,tag))
