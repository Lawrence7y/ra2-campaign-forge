# s_reach2.py -- R277 S: 用字节级 E8/E9 + dword 指针重做可达性，并 dump 命中点上下文
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def load(p):
    pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
    return pe,d,ib,t
def ova(pe,d,ib,off):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if s.PointerToRawData<=off<s.PointerToRawData+s.SizeOfRawData: return bv+(off-s.PointerToRawData)
def vao(pe,d,ib,va):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
def bytescan(pe,d,ib,t,tgt):
    lo=t.PointerToRawData; hi=lo+min(t.Misc_VirtualSize,t.SizeOfRawData)
    hits=[]
    for off in range(lo,hi-4):
        op=d[off]
        if op in (0xE8,0xE9):
            site=ova(pe,d,ib,off); rel=struct.unpack_from('<i',d,off+1)[0]
            if site is not None and site+5+rel==tgt: hits.append((op,site))
        if op==0x68:  # push imm32
            if struct.unpack_from('<I',d,off+1)[0]==tgt: hits.append((0x68,ova(pe,d,ib,off)))
    return hits
def dwordrefs(d,tgt):
    pat=struct.pack('<I',tgt)
    return [i for i in range(len(d)-3) if d[i:i+4]==pat]
for p in ("ra2bench/XYR.dll","ra2bench/xwis.dll"):
    pe,d,ib,t=load(p)
    print("="*72); print(p)
    tgts=[0x1000bb90,0x10025fc0,0x10025f70,0x10025b30,0x10025c80,0x10025910,0x100253e0,0x10026000]
    if 'xwis' in p: tgts=[0x10033ce0,0x10033c30,0x10033d3d,0x10033b70]
    for k in tgts:
        b=bytescan(pe,d,ib,t,k); dr=dwordrefs(d,k)
        print("  %08x : code-refs=%d %s ; dword=%d %s"%(k,len(b),[(hex(o),hex(s)) for o,s in b][:6],len(dr),[hex(x) for x in dr[:4]]))
print("\n"+"="*72); print("XYR: 0x1002ad35 命中点上下文")
pe,d,ib,t=load("ra2bench/XYR.dll")
o=vao(pe,d,ib,0x1002ad00)
for i in md.disasm(d[o:o+0x80],0x1002ad00):
    m=''
    if i.address in (0x1002ad35,0x1002ad4d): m='   <== call 0x1000bb90'
    print("   %08x: %-8s %-30s%s"%(i.address,i.mnemonic,i.op_str,m))
print("\n  函数起点搜索（向上找 int3 填充边界）:")
va=0x1002ad00; off=vao(pe,d,ib,va)
while d[off-1]==0xCC: off-=1; va-=1
print("   start VA=%08x bytes=%s"%(va,d[off:off+16].hex()))
o2=vao(pe,d,ib,va)
for i in md.disasm(d[o2:o2+0x60],va): print("     %08x: %-8s %s"%(i.address,i.mnemonic,i.op_str))
