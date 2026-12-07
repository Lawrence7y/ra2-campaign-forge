#!/usr/bin/env python3
"""独立复算 A 卡：9 个全段 E8 入站站点的 ecx 准备方式，核验 0x887314 全局槽结论。"""
import json
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE="ra2bench/gamemd.exe"; raw=open(EXE,"rb").read(); pe=pefile.PE(EXE); IB=pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va-IB)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
target=0x4AED70
# 用主会话复算确认的 9 个站点（A 卡观察到的前 7 chunk）
sites=[0x4233e9,0x4236f7,0x423827,0x42389e,0x4302f6,0x4306fa,0x43e8e6,0x468374,0x46841d]
out=[]
for s in sites:
    code=raw[off(s-40):off(s)+1]
    last_ecx=None
    for ins in md.disasm(code, s-40):
        if ins.address>s: break
        if ins.mnemonic in ("mov","lea","pop","xor","add","sub") and ins.op_str.startswith("ecx"):
            last_ecx={"addr":hex(ins.address),"bytes":ins.bytes.hex(),"op":ins.mnemonic,"op_str":ins.op_str}
    out.append({"site":hex(s),"last_ecx_before_call":last_ecx})
# 统计 0x887314 引用
cnt=0; refs=[]
pat=bytes([0x05])+ (0x887314).to_bytes(4,"little")  # mov eax,[0x887314] 等 modrm 05
for i in range(len(raw)-5):
    if raw[i] in (0x05,0x0d,0x15,0x1d,0x25,0x2d,0x35,0x3d) and int.from_bytes(raw[i+1:i+5],"little")==0x887314:
        cnt+=1
        if len(refs)<8: refs.append(hex(IB+i))
res={"sites":out,"ecx_887314_mentions":cnt,"refs_sample":refs,
     "note":"A 卡声称 3 处调用者 ecx 从 0x887314 加载；此处统计全段该地址 disp32 引用作为旁证"}
json.dump(res,open("_r501/recheck_ecx_A.json","w"),indent=2)
print(json.dumps(res,indent=2))
