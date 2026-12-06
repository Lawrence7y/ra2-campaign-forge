# R278 m15：+0x1c/+0x1e/+0x20 状态字节语义 —— 0x4e1990 附近 (Gadget 状态块) + 0x69deb0 内 +0x2d/+0x1c 交互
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
print('=== 0x69deb0 full (slot +0x6c) ===')
for a,s,m,o,h in dec(0x69deb0,0x69dfc0): print('  ',hex(a),h,m,o)
