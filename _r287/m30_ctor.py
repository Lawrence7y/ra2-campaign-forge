# R287：两处 TabClass 视图装载点 0x5be9c9/0x6cfe88（主视图 0x7edfb4）与 0x5be9d3/0x6cfe70（0x5518 视图 0x7edfac）上下文
import pefile, capstone, struct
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
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
for lo,hi,tag in ((0x5be9a0,0x5be9e8,'0x5be9b0 区'),(0x6cfe20,0x6cfec0,'0x6cfe20 构造器区')):
    print('===',tag,'===')
    for a,s,m,o in dec(lo,hi): print('  ',hex(a),m,o)
    print()
print('=== [vtbl+0x54] 实现者 0x4e19d0 与 [vtbl+0x6c] / 槽 0x40 / 0x3c 复核 ===')
for f in (0x4e19d0,0x4e19a0,0x4e19f0,0x4e1a00):
    print('---',hex(f))
    for a,s,m,o in dec(f,f+0x28): print('   ',hex(a),m,o)
