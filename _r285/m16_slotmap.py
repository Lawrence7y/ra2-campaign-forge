#!/usr/bin/env python3
# R285 m16: verify the 9-slot command-vtable map on a second class + resolve 0x734e60 / 0x7ca564 / 0x731060 + indirect-call consumers of slots 2 and 4.
import capstone,pefile,struct
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def u32(va): return struct.unpack_from('<I',b,off(va))[0]
def cstr(va,n=96):
    try:
        r=b[off(va):off(va)+n].split(b'\x00')[0]; return r.decode('latin1')
    except Exception: return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def walk(S,lim=0x200):
    data=b[off(S):off(S)+lim]; ins={}
    for i in md.disasm(data,S):
        ins[i.address]=i
        if i.address>S+lim-0x20: break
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
print('=== second class: SetInfantryTab vtable 0x7eb874 slots 0..8')
sl=[u32(0x7eb874+4*k) for k in range(9)]
for k,v in enumerate(sl):
    print(' slot%d %08x'%(k,v))
    L=walk(v,0x120)
    for i in L:
        ex=''
        if i.mnemonic=='push' and i.op_str.startswith('0x8'):
            s=cstr(i.operands[0].imm)
            if s and all(32<=ord(c)<127 for c in s): ex='   ; "%s"'%s
        print('     ',hex(i.address),i.mnemonic,i.op_str,ex)
print('=== helpers')
for S in (0x734e60,0x7ca564,0x731060):
    L=walk(S,0x180)
    print(' %s n=%d rets=%s'%(hex(S),len(L),[hex(i.address) for i in L if i.mnemonic.startswith('ret')]))
    for i in L[:24]: print('     ',hex(i.address),i.mnemonic,i.op_str)
