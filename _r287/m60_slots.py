# R287：命令槽数组 0xb0c1c0 的构造器背书（元素构造器 0x69dcf0 装 0x7e8088；循环 0x6cfba0 25 次 x 0x60）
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
T0,T1=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
print('=== 元素构造器 0x69dcf0 前 30 条 ===')
for a,s,m,o,b in dec(0x69dcf0,0x69dd60): print('  ',hex(a),m,o,b)
print()
print('=== 槽数组循环 0x6cfb80..0x6cfbd0 ===')
for a,s,m,o,b in dec(0x6cfb80,0x6cfbd0): print('  ',hex(a),m,o,b)
print()
print('=== 0xb0c1c0 相关立即数站点（.text 原始字节扫描）===')
for v in (0xb0c1c0,0xb0cb20,0xb0cb78):
    pat=struct.pack('<I',v); hits=[]; i=raw.find(pat,va2off(T0))
    while i!=-1 and i<va2off(T1):
        hits.append(T0+(i-va2off(T0))); i=raw.find(pat,i+1)
    print(' ',hex(v),'n=',len(hits),[hex(h) for h in hits])
print()
print('=== 25 项 x 0x60 = 0x960 算术自洽：0xb0c1c0 + 25*0x60 =',hex(0xb0c1c0+25*0x60))
