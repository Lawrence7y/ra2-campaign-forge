#!/usr/bin/env python3
"""独立交叉验证：纯字节 E8 rel32 模式 + 两种 lite 扫描范围，定案 0x4aed70 E8 入站真值。"""
import struct, json
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE="ra2bench/gamemd.exe"; raw=open(EXE,"rb").read(); pe=pefile.PE(EXE); IB=pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va-IB)
text=pe.sections[0]; tva=IB+text.VirtualAddress; tsz=text.Misc_VirtualSize
target=0x4AED70
# 方法1 纯字节 E8 rel32（全 .text 原始字节，含数据误报，作为上界参考）
byte_hits=[]
for i in range(off(tva), off(tva)+tsz-5):
    if raw[i]==0xE8:
        rel=struct.unpack_from("<i",raw,i+1)[0]
        addr=IB+(i-off(tva))+text.VirtualAddress
        if addr+5+rel==target: byte_hits.append(addr)
# 方法2 capstone lite 全段
md=Cs(CS_ARCH_X86,CS_MODE_32); lite=[]
for pos in range(0,tsz,65536):
    n=min(65536,tsz-pos); code=raw[off(tva+pos):off(tva+pos)+n]
    for (a,s,m,o) in md.disasm_lite(code,tva+pos):
        if m=="call" and o.startswith("0x"):
            try:
                if int(o,16)==target: lite.append(a)
            except: pass
# 方法3 只扫前 7 个 64KB chunk（验证 A 卡 9 是否为截断伪影）
first7=[]
for pos in range(0,min(7*65536,tsz),65536):
    n=min(65536,tsz-pos); code=raw[off(tva+pos):off(tva+pos)+n]
    for (a,s,m,o) in md.disasm_lite(code,tva+pos):
        if m=="call" and o.startswith("0x"):
            try:
                if int(o,16)==target: first7.append(a)
            except: pass
A9=[0x4233e9,0x4236f7,0x423827,0x42389e,0x4302f6,0x4306fa,0x43e8e6,0x468374,0x46841d]
out={
 "byte_mode_count":len(byte_hits),"byte_mode_first12":[hex(x) for x in byte_hits[:12]],
 "lite_full_count":len(lite),"lite_full_first12":[hex(x) for x in lite[:12]],
 "lite_first7chunks_count":len(first7),"lite_first7chunks":[hex(x) for x in first7],
 "A_card_count":len(A9),"A9_subset_of_lite_full":all(a in lite for a in A9),
 "A9_equals_first7chunks":first7==A9,
 "byte_vs_lite_same":byte_hits==lite,
 "conclusion":"104 为真值；A 卡 9 为前 7 个 64KB chunk 截断伪影" if len(lite)==104 and first7==A9 else "需进一步核对",
}
json.dump(out,open("_r501/recheck_e8_A.json","w"),indent=2)
print(json.dumps(out,indent=2))
