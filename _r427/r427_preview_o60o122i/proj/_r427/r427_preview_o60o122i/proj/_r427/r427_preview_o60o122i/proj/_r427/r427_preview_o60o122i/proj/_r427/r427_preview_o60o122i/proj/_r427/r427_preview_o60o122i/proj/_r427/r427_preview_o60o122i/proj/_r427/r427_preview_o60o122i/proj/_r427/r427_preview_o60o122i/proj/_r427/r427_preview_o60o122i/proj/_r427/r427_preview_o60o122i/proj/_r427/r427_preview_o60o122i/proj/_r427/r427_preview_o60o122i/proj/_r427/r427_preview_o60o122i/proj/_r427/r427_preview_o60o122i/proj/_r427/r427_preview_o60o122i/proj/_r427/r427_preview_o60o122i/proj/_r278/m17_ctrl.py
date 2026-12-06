# R278 m17：+0x1d 命中来源核验（负控假阳性）+ 0x4e1990/0x4e19a0/0x4e19bd 状态块全文
import pefile, struct, capstone
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def va2off(va):
    s=sec_of(va); return None if s is None else s[3]+(va-s[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n] if o is not None else b''
def dw(va):
    d=rd(va,4); return struct.unpack('<I',d)[0] if len(d)==4 else None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a)
        if o is None: break
        got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
print('=== +0x1d hit provenance ===')
print(' slot30 0x4e1970 bytes:',rd(0x4e1970,8).hex())
for a,s,m,o,h in dec(0x4e1970,0x4e1990): print('   ',hex(a),h,m,o)
print()
print('=== 0x4e1990..0x4e19d0 (slot 20/21 state block) ===')
for a,s,m,o,h in dec(0x4e1990,0x4e19d0): print('   ',hex(a),h,m,o)
print()
print('=== 0x7e8088 slots 0x18..0x30 ===')
for off in range(0x18,0x34,4):
    print('   +0x%02x = %s'%(off,hex(dw(0x7e8088+off))))
