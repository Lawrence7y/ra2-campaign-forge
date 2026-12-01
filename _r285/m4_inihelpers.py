#!/usr/bin/env python3
# R285 m4: 0x4739f0 (INI load) and 0x4741f0 (INI enumerate) bodies, branch-reachable walk.
import capstone,pefile,hashlib
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail=True
def walk(S,lim=0x600):
    data=b[off(S):off(S)+lim]; ins={}
    for i in md.disasm(data,S):
        ins[i.address]=i
        if i.address>S+lim-0x40: break
    seen=set(); st=[S]
    while st:
        a=st.pop()
        while a in ins and a not in seen:
            seen.add(a); i=ins[a]; nxt=a+i.size; m=i.mnemonic
            if m.startswith('ret'): break
            if m=='jmp':
                t=i.operands[0]
                if t.type==capstone.x86.X86_OP_IMM and t.imm>a: a=t.imm; continue
                break
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0]
                if t.type==capstone.x86.X86_OP_IMM: st.append(t.imm)
            a=nxt
    return [ins[x] for x in sorted(seen)]
for S,lim in ((0x4739f0,0x600),(0x4741f0,0x500)):
    L=walk(S,lim)
    print('=== %s n=%d rets=%s'%(hex(S),len(L),[hex(i.address) for i in L if i.mnemonic.startswith('ret')]))
    for i in L: print('  ',hex(i.address),i.mnemonic,i.op_str)
