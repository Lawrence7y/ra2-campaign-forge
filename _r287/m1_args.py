# R287 侦察2：分发器分支区完整指令流（看分支前如何准备参数）+ 7 个处理函数入口字节与首 12 条
import pefile, capstone, hashlib
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def backed(va):
    t=sec_of(va); return t is not None and (va-t[1])<t[4]
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
for a,s,m,o in dec(0x6d0680,0x6d0850):
    print(hex(a),m,o)
print('==== handlers ====')
for h in (0x731af0,0x731a30,0x730f30,0x730af0,0x730d60,0x730ea0,0x731a50,0x731a70,0x730a10,0x731060,0x730990,0x7313a0,0x7311c0,0x732950,0x7310d0,d):
    pass
for h in (0x731af0,0x731a30,0x730f30,0x730af0,0x730d60,0x730ea0,0x731a50,0x731a70,0x730a10,0x731060,0x730990,0x7313a0,0x7311c0,0x732950,0x7310d0):
    print('--- ',hex(h), rd(h,16).hex())
    for a,s,m,o in dec(h,h+0x30):
        print('    ',hex(a),m,o)
