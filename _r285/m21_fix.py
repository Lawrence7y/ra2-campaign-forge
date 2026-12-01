#!/usr/bin/env python3
# R285 m21: corrected assertions + resolve the +0/+4 direction contradiction on record 0x87f680.
import capstone,pefile,struct
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def u32(va): return struct.unpack_from('<I',b,off(va))[0]
def cstr(va,n=96):
    try:
        r=b[off(va):off(va)+n].split(b'\x00')[0]; return r.decode('latin1')
    except Exception: return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(S,E): return list(md.disasm(b[off(S):off(E)],S))
print('=== 0x535c20 full (slot1)')
for i in dis(0x535c20,0x535c40): print('  ',hex(i.address),i.mnemonic,i.op_str)
print('=== 0x5fbef0..0x5fbf30 (registration of 0x5fb320)')
for i in dis(0x5fbef0,0x5fbf30): print('  ',hex(i.address),i.mnemonic,i.op_str)
print('=== 0x5fbbc0..0x5fbbe0 (sort call site)')
for i in dis(0x5fbbc0,0x5fbbe0): print('  ',hex(i.address),i.mnemonic,i.op_str)
print('=== 0x5276d0 return value paths')
for i in dis(0x527825,0x527840): print('  ',hex(i.address),i.mnemonic,i.op_str)
for i in dis(0x527860,0x527878): print('  ',hex(i.address),i.mnemonic,i.op_str)
print('cs flags after 0x527878 is the key-value path')
print('=== CreateTeam inline registration: does 0x533140-family write vtable into the object? sample 0x533140')
for i in dis(0x533130,0x533170): print('  ',hex(i.address),i.mnemonic,i.op_str)
