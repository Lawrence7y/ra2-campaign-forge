#!/usr/bin/env python3
# R285 m3: dump 0x535c20 (vtable 0x7eb84c slot1) + base slots 5/6/7 + INI helpers 0x526960/0x526cc0/0x5276d0 + 0x538b80
import capstone,pefile,hashlib,struct
BIN='ra2bench/gamemd.exe'; b=open(BIN,'rb').read(); pe=pefile.PE(BIN); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail=True
def walk(S,limit=0x400):
    data=b[off(S):off(S)+limit]
    ins={}
    for i in md.disasm(data,S):
        ins[i.address]=i
        if i.address>S+limit-0x40: break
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
def asc(va,n=64):
    try: return b[off(va):off(va)+n].split(b'\x00')[0].decode('latin1')
    except Exception: return None
for name,S,lim in [('slot1_0x535c20',0x535c20,0x100),('base_slot5_0x535bd0',0x535bd0,0x80),
                   ('base_slot6_0x535be0',0x535be0,0x80),('base_slot7_0x535bf0',0x535bf0,0x80),
                   ('grow_0x538b80',0x538b80,0x200)]:
    L=walk(S,lim)
    print('===',name,hex(S),'n=',len(L),'rets',[hex(i.address) for i in L if i.mnemonic.startswith('ret')])
    for i in L:
        print('  ',hex(i.address),i.mnemonic,i.op_str,'   ; imm=%s'%(asc(i.operands[0].imm) if (i.mnemonic=='mov' and i.op_str.count('0x8')) else ''))
for name,S,lim in [('ini_count_0x526960',0x526960,0x120),('ini_keyname_0x526cc0',0x526cc0,0x160),('ini_value_0x5276d0',0x5276d0,0x200)]:
    L=walk(S,lim)
    print('===',name,hex(S),'n=',len(L),'rets',[hex(i.address) for i in L if i.mnemonic.startswith('ret')])
    for i in L: print('  ',hex(i.address),i.mnemonic,i.op_str)
