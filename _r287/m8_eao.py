# R287：0x723ea0/0x723eb0/0x723ec0 三函数字节与转发目标；0x7e8088 槽 0x48 取值复核
import pefile, struct, capstone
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
for f in (0x723ea0,0x723eb0,0x723ec0):
    print('=== fn',hex(f),'bytes',rd(f,0x20).hex())
    for a,s,m,o in dec(f,f+0x20): print('   ',hex(a),m,o)
print()
print('0x7e8088 slot table offsets 0x00..0x8c:')
for off in range(0,0x90,4):
    print('  off',hex(off),'slot',off//4,'=',hex(dw(0x7e8088+off)))
