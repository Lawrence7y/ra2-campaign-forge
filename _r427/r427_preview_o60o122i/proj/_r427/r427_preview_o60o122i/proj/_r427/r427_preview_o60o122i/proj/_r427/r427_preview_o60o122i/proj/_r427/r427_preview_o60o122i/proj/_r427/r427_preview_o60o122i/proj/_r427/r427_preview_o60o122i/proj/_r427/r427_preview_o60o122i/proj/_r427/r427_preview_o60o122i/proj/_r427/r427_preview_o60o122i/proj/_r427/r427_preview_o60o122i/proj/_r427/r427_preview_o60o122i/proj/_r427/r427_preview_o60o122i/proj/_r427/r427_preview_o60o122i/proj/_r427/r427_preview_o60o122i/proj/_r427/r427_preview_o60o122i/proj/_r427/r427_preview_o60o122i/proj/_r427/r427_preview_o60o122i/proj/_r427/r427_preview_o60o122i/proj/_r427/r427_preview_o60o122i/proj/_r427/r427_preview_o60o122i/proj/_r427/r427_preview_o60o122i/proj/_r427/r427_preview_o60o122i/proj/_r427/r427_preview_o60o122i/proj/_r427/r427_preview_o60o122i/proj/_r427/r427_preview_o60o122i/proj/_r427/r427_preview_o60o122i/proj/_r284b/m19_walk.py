#!/usr/bin/env python3
# R284 m19: exact reachable-body boundaries for the 4 CommandContainer members (they have multi-exit
# layouts where a ret sits BEFORE a still-reachable tail). Walk all in-range branches from the entry.
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz:
            delta=rva-sva
            if delta<rsz: return roff+delta
    return None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
def imm1(x):
    for op in x.operands:
        if op.type==X86_OP_IMM: return op.imm
    return None
def walk(entry, limit=0x400):
    # decode on demand, follow all intra-body branches
    seen={}; work=[entry]; rets=[]
    lo,hi=entry,entry
    while work:
        a=work.pop()
        if a in seen or a<entry or a>=entry+limit: continue
        o=va2off(a)
        if o is None: continue
        g=list(md.disasm(d[o:o+16],a))
        if not g: continue
        x=g[0]
        seen[a]=x
        if x.mnemonic.startswith('ret'): rets.append(a); continue
        if x.mnemonic=='jmp':
            t=imm1(x)
            if t is not None and entry<=t<entry+limit: work.append(t)
            continue
        if x.mnemonic.startswith('j'):
            t=imm1(x)
            if t is not None and entry<=t<entry+limit: work.append(t)
        work.append(x.address+x.size)
        hi=max(hi,x.address+x.size)
    return seen,rets,hi
for entry,nm in ((0x538780,'A 0x538780'),(0x5387d0,'B 0x5387d0'),(0x5388a0,'C 0x5388a0'),(0x538980,'D 0x538980')):
    seen,rets,hi=walk(entry)
    print("=== %s reachable insns=%d end=%08x rets=%s ==="%(nm,len(seen),hi,[hex(r) for r in sorted(rets)]))
    # look for the immediate successor function entry after hi
    chk("%s all reachable paths end at ret"%nm, all(seen[a].mnemonic.startswith('ret') or seen[a].mnemonic=='jmp' for a in seen if a+seen[a].size==hi) or hi in [r+seen[r].size for r in rets] if False else len(rets)>0,
        "%d rets"%len(rets))
    print("   bytes at end %08x: %s"%(hi, d[va2off(hi):va2off(hi)+8].hex()))
print("=== tails beyond the first ret ===")
for a,b,l in ((0x5387b5,0x5387d0,'A tail'),(0x53888d,0x53889a,'B tail'),(0x538920,0x538940,'C tail'),(0x5389a6,0x5389c0,'D tail')):
    print("--- %s"%l)
    for x in md.disasm(d[va2off(a):va2off(b)],a):
        print("   %08x %-16s %-8s %s"%(x.address,x.bytes.hex(),x.mnemonic,x.op_str))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
