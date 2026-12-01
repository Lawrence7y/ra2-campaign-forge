import pefile, capstone, struct, re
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
def fn(a0,cap=0x1000):
    out=[];a=a0;end=a0+cap
    while a<end and a<T1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True
            if ins.mnemonic.startswith('ret') or (ins.mnemonic=='jmp' and ins.op_str.startswith('0x')): return out
            break
        if not got: break
    return out
print('0x5be9bd bytes:', rd(0x5be9bd,10).hex(), '-> expect c786185500 00bc1f7e00? len', len(rd(0x5be9bd,10)))
for a,s,m,o in fn(0x5be9b0,0x40): print('  ',hex(a),m,o,s,rd(a,s).hex())
print()
print('0x6cfe6e bytes', rd(0x6cfe6e,6).hex())
print()
print('--- 8 handler 的 [reg+<0x60] 命中明细 ---')
for f in (0x731af0,0x731a30,0x730f30,0x730af0,0x730d60,0x730ea0,0x731a50,0x731a70):
    b=fn(f)
    hits=[(hex(a),m,o) for a,s,m,o in b for mm in re.finditer(r'\[(\w+) \+ (0x[0-9a-f]+)\]',o) if int(mm.group(2),16)<0x60]
    print(' ',hex(f),'nins',len(b),'end',hex(b[-1][0]),b[-1][2],b[-1][3],'hits',hits)
print()
print('--- 0x730af0 尾 ---')
b=fn(0x730af0); 
for x in b[-6:]: print('   ',hex(x[0]),x[2],x[3])
print()
print('--- 0x7310d0 尾与 0x731130 ---')
b=fn(0x7310d0)
for x in b[-6:]: print('   ',hex(x[0]),x[2],x[3])
print(' target of last jmp:', b[-1][3])
print('0x73112f bytes', rd(0x73112f,8).hex())
