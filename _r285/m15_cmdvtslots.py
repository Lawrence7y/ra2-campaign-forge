#!/usr/bin/env python3
# R285 m15: remaining slots of the CreateTeam vtable 0x7eb84c (0x535c40/0x535c70/0x535c90/0x535cd0/0x535cc0) + 0x535d00 base slot0.
import capstone,pefile
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def cstr(va,n=96):
    try:
        r=b[off(va):off(va)+n].split(b'\x00')[0]; return r.decode('latin1')
    except Exception: return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def walk(S,lim=0x400):
    data=b[off(S):off(S)+lim]; ins={}
    for i in md.disasm(data,S):
        ins[i.address]=i
        if i.address>S+lim-0x30: break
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
for S in (0x535c40,0x535c70,0x535c90,0x535cc0,0x535cd0,0x535d00,0x535cf0):
    L=walk(S)
    print('=== %s n=%d rets=%s'%(hex(S),len(L),[hex(i.address) for i in L if i.mnemonic.startswith('ret')]))
    for i in L:
        ex=''
        if i.mnemonic=='push' and i.op_str.startswith('0x'):
            s=cstr(i.operands[0].imm)
            if s and all(32<=ord(c)<127 for c in s): ex='   ; "%s"'%s
        print('  ',hex(i.address),i.mnemonic,i.op_str,ex)
