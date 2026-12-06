# R278 m12：判定 0x4e1a00 (vt+0x5c) 是否是 Gadget 派生类共享的「取 UI 根链」例程
import pefile, struct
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
def cstr(va):
    o=va2off(va)
    if o is None: return '?'
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
def cls_of(vt):
    col=dw(vt-4)
    if not col or not sec_of(col): return None
    ptd=dw(col+0xc); chd=dw(col+0x10)
    if not ptd or not sec_of(ptd): return None
    nm=cstr(ptd+8)
    if not chd or not sec_of(chd): return (nm,None)
    return (nm, dw(chd+8))
bases=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,
       0x7e81a4,0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,
       0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
print('%-9s %-40s %-10s %-10s %-10s'%('vbase','class','+0x2c','+0x34','+0x5c'))
for vb in bases:
    nm,nb=cls_of(vb)
    print('%-9s %-40s %-10s %-10s %-10s'%(hex(vb),nm,hex(dw(vb+0x2c)),hex(dw(vb+0x34)),hex(dw(vb+0x5c))))
print()
print('=== positive control: is 0x4e1a00 reached as a real call target? sites in .text (call 0x4e1a00) ===')
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
TEXT=sec_of(0x401000); T0,T1=TEXT[1],TEXT[1]+TEXT[2]
direct=[]; ind=0
a=T0
while a<T1:
    e=min(a+0x40000,T1); o=va2off(a); buf=raw[o:o+(e-a)]
    for addr,size,mn,ops in md.disasm_lite(buf,a):
        if mn=='call' and ops=='0x4e1a00': direct.append(addr)
    a=e
print(' direct call 0x4e1a00 count =',len(direct),[hex(x) for x in direct])
print()
print('=== call [reg+0x5c] sites and their ecx source (first 20) ===')
