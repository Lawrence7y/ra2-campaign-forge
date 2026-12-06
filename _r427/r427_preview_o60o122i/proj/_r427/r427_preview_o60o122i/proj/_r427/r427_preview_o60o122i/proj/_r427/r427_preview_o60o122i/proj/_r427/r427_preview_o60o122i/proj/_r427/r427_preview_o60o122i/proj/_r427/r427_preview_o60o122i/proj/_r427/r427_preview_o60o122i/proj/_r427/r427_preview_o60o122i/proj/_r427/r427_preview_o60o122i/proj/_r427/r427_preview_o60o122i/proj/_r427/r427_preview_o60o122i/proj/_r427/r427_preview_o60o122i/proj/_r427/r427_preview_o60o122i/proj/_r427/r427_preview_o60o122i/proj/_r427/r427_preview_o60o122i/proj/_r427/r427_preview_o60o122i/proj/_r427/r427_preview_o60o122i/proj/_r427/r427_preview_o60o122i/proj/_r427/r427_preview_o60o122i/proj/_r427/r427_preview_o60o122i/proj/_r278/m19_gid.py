# R278 m19：命令槽对象 +4 (gadget ID) 的装载与消费者 —— 判 0x5565f0(+0x20) 清 +4/+8 的语义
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
print('=== 0x556620 (slot +0x04 = [this+4] getter) full ===')
for a,s,m,o,h in dec(0x556620,0x556640): print('  ',hex(a),h,m,o)
print()
print('=== 0x556640 (+0x18) / 0x556670 (+0x1c) full ===')
for a,s,m,o,h in dec(0x556640,0x5566a0): print('  ',hex(a),h,m,o)
print()
print('=== writes to [reg+4] within 0x6cfba0..0x6d0680 (slot array init region) ===')
a=0x6cfba0
for a,s,m,o,h in dec(0x6cfba0,0x6d0680):
    if ('+ 4]' in o or '+ 8]' in o) and ('mov' in m or 'lea' in m):
        print('  ',hex(a),h,m,o)
