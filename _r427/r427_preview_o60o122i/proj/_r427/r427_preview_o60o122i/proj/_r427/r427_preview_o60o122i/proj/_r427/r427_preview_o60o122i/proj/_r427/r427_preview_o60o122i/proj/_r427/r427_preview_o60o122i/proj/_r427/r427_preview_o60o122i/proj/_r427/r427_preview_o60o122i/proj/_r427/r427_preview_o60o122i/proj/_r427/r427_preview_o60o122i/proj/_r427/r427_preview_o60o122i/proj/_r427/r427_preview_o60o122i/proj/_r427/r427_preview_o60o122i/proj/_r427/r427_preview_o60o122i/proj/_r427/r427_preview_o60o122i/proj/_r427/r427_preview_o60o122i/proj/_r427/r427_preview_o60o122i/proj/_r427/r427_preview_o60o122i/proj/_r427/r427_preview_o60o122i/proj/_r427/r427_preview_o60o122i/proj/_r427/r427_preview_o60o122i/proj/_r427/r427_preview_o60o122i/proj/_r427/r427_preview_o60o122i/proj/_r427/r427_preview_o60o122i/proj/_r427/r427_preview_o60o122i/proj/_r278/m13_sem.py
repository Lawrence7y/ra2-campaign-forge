# R278 m13：共享块三槽语义 —— 0x4e1920(+0x34) / 0x4e1570(+0x2c) / 0x4e1a00(+0x5c) 全文 + 链遍历字段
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
for name,s,e in (('0x4e1920 (shared +0x34)',0x4e1920,0x4e1960),
                 ('0x4e1570 (shared +0x2c)',0x4e1570,0x4e15a0),
                 ('0x4e1480 (+0x24)',0x4e1480,0x4e14a0),
                 ('0x4e14c0 (+0x30)',0x4e14c0,0x4e1510)):
    print('===',name,'===')
    for a,s2,m,o,h in dec(s,e): print('  ',hex(a),h,m,o)
    print()
