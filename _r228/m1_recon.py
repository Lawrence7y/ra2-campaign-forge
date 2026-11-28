# -*- coding: utf-8 -*-
"""R228 m1 recon：0x7ed9bc 7 槽 vftable 目标 + 0x6f06e0 到达面 一次取证"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

def dwh(a): return struct.unpack_from('<I', DATA, f2o(a))[0]
print("sha check: skip")
# A: 0x7ed9bc 7 slots
print("== A 0x7ed9bc 连续区 ==")
base=0x7ed9bc
for i in range(10):
    a=base+4*i; v=dwh(a)
    print("  slot%d @%08x = %08x  sec=%s" % (i, a, v, sec_of(v)))
# find preceding/following
print("\n== A2 区前后 8 dword ==")
for a in range(base-32, base+4*10, 4):
    print("  %08x = %08x %s" % (a, dwh(a), sec_of(dwh(a))))

md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
print("\n== insn count ==", len(INS))
ADDR=[i[0] for i in INS]
def detail(a,n=14):
    o=f2o(a); out=[]
    for i in md.disasm(DATA[o:o+80], a):
        out.append("%08x %-8s %s" % (i.address,i.mnemonic,i.op_str))
        if len(out)>=n: break
    return out

# B: each slot target body
print("\n== B slot bodies (first 14 insns) ==")
tg=[]
for i in range(7):
    v=dwh(base+4*i)
    tg.append(v)
    print("--- slot%d = %08x" % (i,v))
    for l in detail(v): print("    "+l)

# C: call/jmp arriving at slots
print("\n== C 直接 call/jmp 到达 ==")
for t in tg:
    r=[a for a,sz,mn,ops in INS if mn in ('call','jmp') and ops=='0x%x'%t]
    print("  %08x : %d %s" % (t,len(r),['%08x'%x for x in r[:8]]))

# D: dword occurrences of 0x7ed9bc and 0x6f06e0 in all sections
print("\n== D dword 出现次数 ==")
for t in (0x7ed9bc, 0x6f06e0, 0x7f47d0, 0x7f6bf4):
    pat=struct.pack('<I',t); tot=[]
    for n,va,vs,raw,rs in SECS:
        c=DATA[raw:raw+rs].count(pat)
        if c: tot.append((n,c))
    print("  %08x : %s" % (t,tot))
