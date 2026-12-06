# r_recheck.py -- R277 R: 复算子代理 #928 的 C4/C6 修正（§2.12 规则 D）
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
def vao(va):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
def ova(off):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if s.PointerToRawData<=off<s.PointerToRawData+s.SizeOfRawData: return bv+(off-s.PointerToRawData)
t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
lo,hi=t.PointerToRawData,t.PointerToRawData+min(t.Misc_VirtualSize,t.SizeOfRawData)
print("[C6 复算] E8 rel32 直接命中 0x1000bb90（字节法，不依赖反汇编器）")
tgt=0x1000bb90; byte_hits=[]
for off in range(lo,hi-4):
    if d[off]==0xE8:
        site=ova(off)
        if site is None: continue
        rel=struct.unpack_from('<i',d,off+1)[0]
        if site+5+rel==tgt: byte_hits.append(site)
print("   byte-level E8 hits = %d %s"%(len(byte_hits),[hex(x) for x in byte_hits]))
print("[C6 反控] 同一字节法对两个不该被调用的地址：")
for t2 in (0x1000bb90+1, 0x1000bba0, 0x10026010):
    n=0
    for off in range(lo,hi-4):
        if d[off]==0xE8:
            site=ova(off); rel=struct.unpack_from('<i',d,off+1)[0]
            if site+5+rel==t2: n+=1
    print("   target %08x -> %d"%(t2,n))
print("\n[C6 为何主会话单次扫描漏掉] 复现我的 disasm_lite 扫描对该地址的打印形态")
found=[]
for off in range(lo,hi,0x10000):
    base=ib+t.VirtualAddress+(off-lo)
    for a,sz,mn,ops in md.disasm_lite(d[off:min(off+0x10000,hi)],base):
        if mn in ('call','jmp') and ops.strip()=='0x1000bb90': found.append((a,mn,ops))
print("   disasm_lite exact-target hits = %d %s"%(len(found),[(hex(a),m,o) for a,m,o in found]))
print("\n[C4 复算] 拒绝分支的 SetLastError 立即数（逐分支）")
def code(a,b):
    for i in md.disasm(d[vao(a):vao(a)+(b-a)],a): print("   %08x: %-8s %-30s [%s]"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("   branch1 0x10025d03 (头长度/魔数失败):")
code(0x10025d03,0x10025d24)
print("   branch2 0x10025f03 (条目循环走完未命中):")
code(0x10025f03,0x10025f27)
print("   branch3 0x10025abe (section-finder 失败):")
code(0x10025abe,0x10025ae5)
print("   branch4 0x10025ac9 .. 0x10025adc")
code(0x10025ac9,0x10025ae0)
