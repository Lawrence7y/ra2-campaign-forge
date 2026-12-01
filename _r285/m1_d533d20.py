#!/usr/bin/env python3
# R285 m1: full disasm of 0x533d20 with control-flow-reachable walk (branch-aware bounds).
import hashlib, capstone, pefile
BIN='ra2bench/gamemd.exe'; b=open(BIN,'rb').read(); pe=pefile.PE(BIN); IB=0x400000
print('sha16', hashlib.sha256(b).hexdigest()[:16])
def off(va): return pe.get_offset_from_rva(va-IB)
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail=True
S=0x533d20
data=b[off(S):off(S)+0x400]
ins={}
for i in md.disasm(data,S):
    ins[i.address]=i
    if i.address> S+0x300: break
# branch-aware reachable walk
seen=set(); stack=[S]
while stack:
    a=stack.pop()
    while a in ins and a not in seen:
        seen.add(a); i=ins[a]
        m=i.mnemonic
        nxt=a+i.size
        if m.startswith('ret'):
            break
        if m=='jmp':
            t=i.operands[0]
            if t.type==capstone.x86.X86_OP_IMM and t.imm>a:
                a=t.imm; continue
            break
        if m.startswith('j') or m.startswith('loop'):
            t=i.operands[0]
            if t.type==capstone.x86.X86_OP_IMM: stack.append(t.imm)
        a=nxt
addrs=sorted(seen)
print('n_insn', len(addrs), 'first', hex(addrs[0]), 'last', hex(addrs[-1]))
rets=[hex(a) for a in addrs if ins[a].mnemonic.startswith('ret')]
print('rets', rets)
for a in addrs:
    i=ins[a]; print(hex(a), i.mnemonic, i.op_str)
