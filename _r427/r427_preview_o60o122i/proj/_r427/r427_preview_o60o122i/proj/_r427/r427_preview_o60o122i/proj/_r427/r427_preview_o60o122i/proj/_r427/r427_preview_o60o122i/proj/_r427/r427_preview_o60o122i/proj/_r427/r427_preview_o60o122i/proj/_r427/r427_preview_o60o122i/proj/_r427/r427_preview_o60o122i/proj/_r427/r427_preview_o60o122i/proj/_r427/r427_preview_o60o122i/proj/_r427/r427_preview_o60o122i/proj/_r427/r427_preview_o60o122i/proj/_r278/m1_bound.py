# R278 m1：宿主函数定界 + 两张虚表槽值 + 0x34 实现者反汇编
import pefile, capstone, struct, hashlib
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a)
        if o is None: break
        got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
print('=== 0x6d05e4..0x6d06c0 (host tail of 0x6d04f0) ===')
for a,s,m,o in dec(0x6d05e4,0x6d06c0): print(hex(a),m,o)
print()
print('=== functions boundaries in 0x6d04a0..0x6d0500 ===')
for ent in (0x6d04a0,0x6d04d0,0x6d04f0):
    ins=dec(ent,ent+0x200)
    # find first ret (c3 / c2)
    end=None
    for a,s,m,o in ins:
        if m in ('ret','retf'): end=a+s; break
        if m=='jmp' and o.startswith('0x'):
            # forward jmp beyond region = tail
            pass
    print('FUNC',hex(ent),'n_ins',len(ins),'first_ret_end',hex(end) if end else None)
print()
print('=== TabClass main vtable 0x7edfb4 slots 0..20 ===')
for i in range(0,21):
    print('  slot',i,'off',hex(i*4),'=',hex(dw(0x7edfb4+i*4)))
print('=== ToggleClass vtable 0x7e8088 slots 0..14 ===')
for i in range(0,15):
    print('  slot',i,'off',hex(i*4),'=',hex(dw(0x7e8088+i*4)))
print()
print('=== impl TabClass vt+0x34 = ', hex(dw(0x7edfb4+0x34)),'===')
t=dw(0x7edfb4+0x34)
for a,s,m,o in dec(t,t+0x120): print('   ',hex(a),m,o)
print('=== impl ToggleClass vt+0x20 = ', hex(dw(0x7e8088+0x20)),'===')
t2=dw(0x7e8088+0x20)
for a,s,m,o in dec(t2,t2+0xa0): print('   ',hex(a),m,o)
