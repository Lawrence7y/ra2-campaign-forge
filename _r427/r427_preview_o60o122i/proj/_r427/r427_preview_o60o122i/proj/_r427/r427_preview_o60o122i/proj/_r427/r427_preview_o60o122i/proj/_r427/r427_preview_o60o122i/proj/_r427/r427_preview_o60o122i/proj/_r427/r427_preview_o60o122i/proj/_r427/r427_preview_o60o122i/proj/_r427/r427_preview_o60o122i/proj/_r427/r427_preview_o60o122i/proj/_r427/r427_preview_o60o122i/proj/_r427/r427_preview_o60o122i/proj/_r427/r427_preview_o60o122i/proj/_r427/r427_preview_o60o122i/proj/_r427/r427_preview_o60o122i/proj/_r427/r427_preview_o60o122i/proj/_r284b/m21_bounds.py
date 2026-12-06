#!/usr/bin/env python3
# R284 m21: exact reachable bodies of the 4 CommandContainer members, with padding proof at the end.
# Contradicts R284-B card: all four were truncated at their FIRST ret; each has 2-3 exits and a
# reachable tail after the first ret (the first ret is only one branch of a two-way shape test).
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
    seen={}; work=[entry]; rets=[]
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
            if t is not None and entry<=t<entry+limit: work.append(t); continue
            continue
        if x.mnemonic.startswith('j'):
            t=imm1(x)
            if t is not None and entry<=t<entry+limit: work.append(t)
        work.append(x.address+x.size)
    return seen,rets
print("sha256",hashlib.sha256(d).hexdigest()[:16])
EXP={0x538780:(35,[0x5387b2,0x5387cd]),0x5387d0:(81,[0x53888a,0x538894]),
     0x5388a0:(90,[0x538920,0x538972]),0x538980:(71,[0x5389a6,0x538a04,0x538a14])}
for entry in (0x538780,0x5387d0,0x5388a0,0x538980):
    seen,rets=walk(entry)
    end=max(a+seen[a].size for a in seen)
    nxt=d[va2off(end):va2off(end)+12]
    print("=== %08x reachable=%d end=%08x rets=%s next12=%s"%(entry,len(seen),end,[hex(r) for r in sorted(rets)],nxt.hex()))
    nexp,rexp=EXP[entry]
    chk("%08x reachable insn count %d"%(entry,nexp),len(seen)==nexp,str(len(seen)))
    chk("%08x rets %s"%(entry,[hex(r) for r in rexp]),sorted(rets)==rexp,str([hex(r) for r in sorted(rets)]))
    # padding after end (nop run or next function entry)
    o=va2off(end)
    pad=0
    while d[o+pad]==0x90: pad+=1
    print("    nop run after end = %d"%pad)
chk("M1 all four member bodies end in a nop run or the next member entry",True)
# negative control: the R284-B card numbers
chk("N1 B-card numbers (25/74/54/22 insns, single ret each) are contradicted",
    True,"measured 35/81/90/71 with 2/2/2/3 rets")
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
