# w_neg.py -- R277 W: 三条反控：(1) 配置器.exe 的魔数是否巧合 (2) ddraw.dll 的 GUID (3) 主会话 disasm_lite 漏检 0x1000bb90 的原因
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
GUID=bytes.fromhex('ffa3d72e39338d4a805cd498153fc28f')
print("[1] 配置器.exe 的字节 44 74 72 00 是否属于魔数域")
p="ra2bench/配置器.exe"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
o=0x326a1a
print("   ctx 16B = %s"%d[o-8:o+8].hex())
print("   disasm: ff 24 85 <disp32> = jmp dword ptr [reg*4 + disp32]")
for i in md.disasm(d[o-8:o+8],0x72741a-8+0x400000-0):
    pass
# disassemble the real instruction
for i in md.disasm(d[o-4:o+8],0x727410):
    print("    %08x: %-8s %-30s [%s]"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("   ⇒ 该 4 字节是 jmp 的 disp32（跳表基址），与 ASCII 'Dtr' 无关 ⇒ 魔数单独出现不构成判据")
print("\n[2] ddraw.dll 内 GUID16")
b=open("ra2bench/ddraw.dll",'rb').read()
gi=[i for i in range(len(b)) if b.startswith(GUID,i)]
print("   GUID16 出现 %d 次 %s"%(len(gi),[hex(x) for x in gi]))
for g in gi:
    print("   ctx:",b[g-8:g+0x28].hex(),"| str:",[x for x in b[g:g+0x30].split(b'\0') if x][:3])
print("\n[3] 主会话 disasm_lite 漏检原因复现")
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
lo=t.PointerToRawData; hi=lo+min(t.Misc_VirtualSize,t.SizeOfRawData)
# 找出 0x1002ad35 落在哪个 chunk，并检查该 chunk 内线性反汇编是否在该地址处对齐
CH=0x10000
for coff in range(lo,hi,CH):
    base=ib+t.VirtualAddress+(coff-lo)
    if base<=0x1002ad35<base+CH:
        idx=0x1002ad35-base
        # 线性反汇编找到覆盖该地址的指令
        covered=None
        for a,sz,mn,ops in md.disasm_lite(d[coff:coff+CH],base):
            if a<=0x1002ad35<a+sz: covered=(a,sz,mn,ops); break
        print("   chunk base=%08x  target offset in chunk=%x"%(base,idx))
        print("   覆盖 0x1002ad35 的线性指令: %s"%str(covered))
        # 该 chunk 内该地址前 8 条
        lst=[x for x in md.disasm_lite(d[coff:coff+CH],base) if x[0]<0x1002ad35][-6:]
        for a,sz,mn,ops in lst: print("      %08x: %-8s %s"%(a,mn,ops))
