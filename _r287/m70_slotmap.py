# R287：TabClass 主视图 0x7edfb4 的 {0x30,0x34,0x38,0x48} 槽映射 + 命令槽 0x7e8088 的 0x48 槽实现者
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
def one(va):
    for ins in md.disasm(rd(va,16),va):
        return ins.mnemonic,ins.op_str,ins.bytes.hex()
    return None
for vt,name in ((0x7edfb4,'TabClass 主视图'),(0x7e8088,'命令槽元素 ShapeButtonClass')):
    print('==',name,hex(vt))
    for off in (0x2c,0x30,0x34,0x38,0x48):
        t=dw(vt+off); m,o,b=one(t)
        print('   slot %2d off 0x%02x -> %s   (%s %s)  bytes=%s' % (off//4,off,hex(t),m,o,b))
print()
print('0x4c9150 8 bytes', rd(0x4c9150,8).hex())
print('0x4f42f0 8 bytes', rd(0x4f42f0,8).hex())
print('0x4f4450 8 bytes', rd(0x4f4450,8).hex())
print('0x4f4410 8 bytes', rd(0x4f4410,8).hex())
print()
print('分发器内 [vtbl+K] 站点目标（esi=[TabClass this], [esi]=0x7edfb4）:')
for site in (0x6d06ba,0x6d0883,0x6d08c8,0x6d08e6,0x6d095e):
    m,o,b=one(site); print('  ',hex(site),m,o,b)
