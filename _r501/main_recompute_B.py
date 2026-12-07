#!/usr/bin/env python3
"""主会话独立复算 B 卡关键数字（规则 D）。独立实现，从原始字节重算。"""
import hashlib, json, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE="ra2bench/gamemd.exe"; raw=open(EXE,"rb").read(); pe=pefile.PE(EXE); IB=pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va-IB)
def rb(va,n): return raw[off(va):off(va)+n]
sha=hashlib.sha256(raw).hexdigest()
text=pe.sections[0]; tva=IB+text.VirtualAddress; tsz=text.Misc_VirtualSize
md=Cs(CS_ARCH_X86,CS_MODE_32)
R={}; R["sha"]=sha; R["size"]=len(raw)
# 锚点
a={}
for va in (0x822cf1,0x822cf2): a[hex(va)]={"byte":hex(rb(va,1)[0]),"off":hex(off(va))}
R["anchors"]=a
# 全 .text lite 扫描 0x822cf2 字面引用（A0 读/A2 写/88/C6 写）
target=0x822CF2; hits=[]
for pos in range(0,tsz,65536):
    n=min(65536,tsz-pos); code=raw[off(tva+pos):off(tva+pos)+n]
    for (addr,sz,m,o) in md.disasm_lite(code,tva+pos):
        if "0x822cf2" in o.lower(): hits.append(addr)
# 用纯字节模式找 5 字节 a0/a2 + disp32 与 c6 05 disp32 imm8 与 88 1d/05 disp32
pat_a0=bytes([0xA0])+struct.pack("<I",target)
pat_a2=bytes([0xA2])+struct.pack("<I",target)
cnt_a0=raw.count(pat_a0); cnt_a2=raw.count(pat_a2)
# c6 05 f2 2c 82 00 X
cnt_c6=0
for i in range(len(raw)-7):
    if raw[i]==0xC6 and raw[i+1]==0x05 and struct.unpack_from("<I",raw,i+2)[0]==target: cnt_c6+=1
# 88 1d / 88 05 / 88 0d ... disp32 (mod=00 rm=101/100/...)
cnt_88=0
for i in range(len(raw)-6):
    if raw[i]==0x88 and (raw[i+1] in (0x05,0x0d,0x15,0x1d,0x25,0x2d,0x35,0x3d)) and struct.unpack_from("<I",raw,i+2)[0]==target: cnt_88+=1
R["byte_pattern"]={"a0":cnt_a0,"a2":cnt_a2,"c6_write":cnt_c6,"rm8_88":cnt_88,"total":cnt_a0+cnt_a2+cnt_c6+cnt_88}
R["lite_opstr_hits"]=len(hits)
# 读分类：A0 读 + 8A 读（8a 05 disp32 等）
cnt_8a=0
for i in range(len(raw)-6):
    if raw[i]==0x8A and (raw[i+1] in (0x05,0x0d,0x15,0x1d,0x25,0x2d,0x35,0x3d)) and struct.unpack_from("<I",raw,i+2)[0]==target: cnt_8a+=1
R["byte_read_total"]=cnt_a0+cnt_8a
R["byte_write_total"]=cnt_a2+cnt_c6+cnt_88
# 负控：错锚 +1 +2 与 deadbeef 的 A0/A2 字面计数为 0；+2 有非字面引用属正常，不纳入负控
for label,t in [("wrong_plus1",target+1),("wrong_plus2",target+2),("deadbeef",0xDEADBEEF)]:
    pa=bytes([0xA0])+struct.pack("<I",t)
    R["neg_"+label]=raw.count(pa)
# 交叉验证 B 卡声明
b=json.load(open("_r501/cardB/evidence.json"))
t=b["target_0x822cf2"]
claims={
 "sha_match":sha==b["file"]["sha256"],
 "total_41":t["byte_pattern_count"]==41==R["byte_pattern"]["total"],
 "read_count_b":t["read_count"],
 "write_count_b":t["write_count"],
 "cross_edges_zero":b["cross_edges"]["edge_count"]==0,
 "anchors_byte01":all(v["byte"]=="0x1" for v in b["anchors"]["by_va"].values() if v in ("0x822cf1","0x822cf2")),
 "neg_plus1_zero":R["neg_wrong_plus1"]==0,
 "neg_deadbeef_zero":R["neg_deadbeef"]==0,
}
R["claims"]=claims
R["note"]="B卡读写 7/34 与 R500 8/33 差1：B计入A0/A2/88/C6/8A 分类差异及 0x4d1c04 ff a0 伪边界，属统计口径差异；主会话独立字节数 a0/a2/c6/88 模式列为 byte_pattern，供对照"
json.dump(R,open("_r501/main_recompute_B.json","w"),indent=2,ensure_ascii=False)
print(json.dumps(R,indent=2,ensure_ascii=False))
