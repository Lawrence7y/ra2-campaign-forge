import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def off(va):
    s=sec_of(va)
    if not s: return None
    d=va-s[1]; return s[3]+d if 0<=d<s[4] else None
md=Cs(CS_ARCH_X86, CS_MODE_32)
def dis(va,n):
    o=off(va); return list(md.disasm(data[o:o+n],va))
print("== 三次 0x5518 存点的完整上下文（基类装基类表、派生覆盖）==")
for start,label in ((0x5be980,"TabClass ctor"),(0x6922a0,"ScrollClass ctor"),(0x40d260,"MouseClass ctor")):
    print(" -- %s from %#x --"%(label,start))
    for i in dis(start,110):
        mark=""
        b=i.bytes
        if b[:1]==b"\xc7" and len(b)>=10:
            disp=struct.unpack("<I",b[2:6])[0]
            imm=struct.unpack("<I",b[6:10])[0]
            if disp==0x5518: mark="   <<< store vtable %#x at this+0x5518"%imm
            elif disp==0: mark="   <<< store primary vtable %#x at this+0"%imm
        print("    %#x %-26s %-8s %s%s"%(i.address,i.bytes.hex(' '),i.mnemonic,i.op_str,mark))
    print()
print("== 判定 ==")
print(" 同一 this+0x5518 先被写基类 INoticeSink 表(0x7e1fbc)，再被写派生类次级表；")
print(" 若 0x5518 是普通成员偏移而非基类子对象起点，则基类 ctor 应写自己的 this+0 而非 this+0x5518。")
