# R278 m14：链字段定标 —— vt+0x44 / vt+0x6c / vt+0x4 / vt+0x54 的实现者与读写字段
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
VT=0x7e8088
print('=== 0x7e8088 slots 0x00..0x64 with impl first instructions ===')
for off in (0x04,0x44,0x54,0x6c,0x48,0x5c,0x60):
    t=dw(VT+off)
    ins=dec(t,t+0x30)
    print('--- slot +0x%02x = %s'%(off,hex(t)))
    for a,s,m,o,h in ins[:8]: print('      ',hex(a),h,m,o)
print()
print('=== TailClass/ControlClass vt+0x4 and vt+0x6c (inheritance base) ===')
for vb,nm in ((0x7e528c,'ControlClass'),(0x7e92bc,'GadgetClass'),(0x7e8118,'ToggleClass')):
    print(' ',nm,hex(vb),'+0x04=',hex(dw(vb+4)),'+0x44=',hex(dw(vb+0x44)),'+0x6c=',hex(dw(vb+0x6c)))
