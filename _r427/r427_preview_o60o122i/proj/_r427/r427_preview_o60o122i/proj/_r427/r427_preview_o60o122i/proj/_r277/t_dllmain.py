# t_dllmain.py -- R277 T: 定位真正 DllMain（0x1002ad35 所在函数），并核 CRT 调用点
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
def vao(va):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
def ova(off):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if s.PointerToRawData<=off<s.PointerToRawData+s.SizeOfRawData: return bv+(off-s.PointerToRawData)
lo,hi=t.PointerToRawData,t.PointerToRawData+min(t.Misc_VirtualSize,t.SizeOfRawData)
def code(a,b,tag):
    print("\n--- %08x..%08x %s ---"%(a,b,tag))
    o=vao(a)
    for i in md.disasm(d[o:o+(b-a)],a): print("   %08x: %-8s %s"%(i.address,i.mnemonic,i.op_str))
va=0x1002ad35; off=vao(va)
while d[off-1]==0xCC: off-=1; va-=1
print("0x1002ad35 所在函数起点 = %08x ; 前 24 字节 = %s"%(va,d[off:off+24].hex()))
code(va,va+0x60,"DllMain 头")
print("\n[谁调用该函数 / 是否被 CRT 以 (hinst,reason,reserved) 调用]")
tgt=va; hits=[]
for o in range(lo,hi-4):
    if d[o] in (0xE8,0xE9):
        site=ova(o); rel=struct.unpack_from('<i',d,o+1)[0]
        if site+5+rel==tgt: hits.append((hex(site),hex(d[o])))
    if d[o]==0x68 and struct.unpack_from('<I',d,o+1)[0]==tgt: hits.append((hex(ova(o)),'push'))
print("   ",hits[:10], " count=",len(hits))
print("   dword refs:",[hex(i) for i in range(len(d)-3) if d[i:i+4]==struct.pack('<I',tgt)][:6])
