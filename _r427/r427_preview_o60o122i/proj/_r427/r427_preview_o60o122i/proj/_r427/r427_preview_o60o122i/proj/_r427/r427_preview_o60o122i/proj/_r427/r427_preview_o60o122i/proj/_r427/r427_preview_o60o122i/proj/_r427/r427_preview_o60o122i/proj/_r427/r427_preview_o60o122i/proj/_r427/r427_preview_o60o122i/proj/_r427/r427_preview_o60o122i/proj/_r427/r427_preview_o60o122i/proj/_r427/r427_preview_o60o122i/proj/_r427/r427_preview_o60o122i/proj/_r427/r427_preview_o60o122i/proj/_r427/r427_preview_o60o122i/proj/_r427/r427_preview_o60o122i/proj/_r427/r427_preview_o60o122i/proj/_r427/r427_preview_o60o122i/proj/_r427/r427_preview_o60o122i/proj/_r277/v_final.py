# v_final.py -- R277 V: 收官复算：入口链 + 三级拷贝记录头 + 控制组
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
def vao(va):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
def code(a,b,tag):
    print("\n-- %08x..%08x %s --"%(a,b,tag))
    for i in md.disasm(d[vao(a):vao(a)+(b-a)],a):
        print("   %08x: %-8s %-32s [%s]"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
code(0x1000ba80,0x1000bac0,"0x1000ba80 (DllMain 第二调用)")
code(0x100260b0,0x10026120,"第二/三级拷贝")
print("\n[入口链总结]")
for a,b,t in ((0x1002aca5,0x1002acc8,"PE entry"),(0x1002acc8,0x1002ad35,"_DllMainCRTStartup"),(0x1000bb90,0x1000bba9,"user DllMain"),(0x10025fc0,0x10025fff,"GetSectionWrapper"),(0x10025f70,0x10025fc0,"FindEntry driver")):
    print("   %-22s %08x..%08x"%(t,a,b))
print("\n[条目结构 0x678 三拷贝]")
print("   [rec+0x00] == 0x678 (entry 总长, 与 arg2 比 <=)")
print("   copy1: VirtualProtect([rec+0x10], [rec+4], 0x40) ; memcpy(dst=[rec+0x10], src=rec+0x1c, n=[rec+4])")
print("   copy2: VirtualProtect([rec+8],    [rec+0x14], 0x40) ; memcpy(dst=[rec+8],    src=rec+0x5c, n=[rec+0x14])")
print("   copy3: VirtualProtect([rec+0x18], [rec+0xc],  0x40) ; memcpy(dst=[rec+0x18], src=rec+0x664, n=[rec+0xc])")
print("   校验: 0x1c + n1 <= 0x5c? 三段 payload 区起点 0x1c/0x5c/0x664, 0x664 > 0x678? %s"%(0x664 < 0x678))
print("\n[控制组] 0x678 作为立即数 cmp 的站点（全 xyr .text）")
t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
lo,hi=t.PointerToRawData,t.PointerToRawData+min(t.Misc_VirtualSize,t.SizeOfRawData)
pat=struct.pack('<I',0x678); occ=[i for i in range(lo,hi) if d[i:i+4]==pat]
print("   n=%d %s"%(len(occ),[hex(ib+t.VirtualAddress+(x-lo)) for x in occ]))
for o in occ: print("   ctx:",d[o-4:o+8].hex())
