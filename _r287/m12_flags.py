# R287：0x7e8088 的 35 个槽函数体内对 [reg+0x1c] / [reg+0x2d] 的读写；0x4e1570 与 0x4e1960 体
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
def func(a0,cap=0x600):
    """线性反汇编到首个 ret/retN/越界，返回指令列表"""
    out=[];a=a0;end=a0+cap
    while a<end and a<T1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True
            if ins.mnemonic.startswith('ret'): return out
            if ins.mnemonic=='jmp' and not ins.op_str.startswith(('dword','e','[',)) and ins.op_str.startswith('0x'):
                t=int(ins.op_str,16)
                if not (a0<=t<a): return out   # 尾跳转出函数
            break
        if not got: break
    return out
slots=[]
n=0
while T0<=dw(0x7e8088+4*n)<T1:
    slots.append(dw(0x7e8088+4*n)); n+=1
print('slots',n)
for f in (0x4e1570,0x4e1960,0x4e14a0,0x4e14b0,0x4e14c0,0x4e1450,0x4e1460):
    body=func(f)
    print('--- %s n=%d end=%s' % (hex(f),len(body),hex(body[-1][0]) if body else '-'))
    for x in body[:24]: print('    ',hex(x[0]),x[2],x[3])
print('=== 槽函数体内 [.+0x1c] / [.+0x2d] 命中 ===')
for i,fn in enumerate(slots):
    body=func(fn)
    hits=[(hex(x[0]),x[2],x[3]) for x in body if re.search(r'\+ 0x(1c|2d)\]', x[3])]
    if hits: print(' slot',i,hex(fn),hits)
