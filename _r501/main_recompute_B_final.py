#!/usr/bin/env python3
"""主会话 B 卡复算定案（规则 D）：独立字节模式 + 与最终 evidence 交叉核验。"""
import json, struct, hashlib
import pefile
EXE="ra2bench/gamemd.exe"; raw=open(EXE,"rb").read(); pe=pefile.PE(EXE); IB=pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va-IB)
def va_of(rawoff): return IB+rawoff-pe.sections[0].PointerToRawData+pe.sections[0].VirtualAddress
target=0x822CF2
sha=hashlib.sha256(raw).hexdigest()
# 纯字节模式（全文件）：a0/a2 5字节 moffs、c6 05 disp32 imm8、88/8a modrm=00 disp32
def moffs(op):
    pat=bytes([op])+struct.pack("<I",target); r=[]; i=0
    while True:
        j=raw.find(pat,i)
        if j<0: break
        r.append(hex(va_of(j))); i=j+1
    return r
a0=moffs(0xA0); a2=moffs(0xA2)
c6=[]
for i in range(len(raw)-7):
    if raw[i]==0xC6 and raw[i+1]==0x05 and struct.unpack_from("<I",raw,i+2)[0]==target: c6.append(hex(va_of(i)))
r88=[]; r8a=[]
for i in range(len(raw)-6):
    if raw[i+1] in (0x05,0x0d,0x15,0x1d,0x25,0x2d,0x35,0x3d) and struct.unpack_from("<I",raw,i+2)[0]==target:
        if raw[i]==0x88: r88.append(hex(va_of(i)))
        elif raw[i]==0x8A: r8a.append(hex(va_of(i)))
byte_reads=len(a0)+len(r8a); byte_writes=len(a2)+len(c6)+len(r88)
b=json.load(open("_r501/cardB/evidence.json")); t=b["target_0x822cf2"]
res={
 "sha_match":sha==b["file"]["sha256"],
 "main_byte_reads":byte_reads,"main_byte_writes":byte_writes,
 "main_byte_total":byte_reads+byte_writes,
 "B_read_count":t["read_count"],"B_write_count":t["write_count"],
 "B_byte_pattern_count":t["byte_pattern_count"],
 "B_distinct_write_hosts":b["host_functions"]["distinct_write_host_count"],
 "B_rmw_pairs":b["rmw_pairs"]["pair_count"],"B_cross_edges":b["cross_edges"]["edge_count"],
 "B_write_imm_values":sorted([k for k in t["write_value_distribution"] if k.startswith("imm:")]),
 "non_binary_are_register_not_imm":all(v in ("reg:al","reg:bl","reg") for k,v in t["write_value_distribution"].items() if not k.startswith("imm:")),
 "cross_edges_zero":b["cross_edges"]["edge_count"]==0,
 "anchors_byte01":b["anchors"]["by_va"]["0x822cf2"]["byte"]=="0x1" and b["anchors"]["by_va"]["0x822cf1"]["byte"]=="0x1",
 "A0_A2_detail":b["target_0x822cf1"]["a0_count"],
}
# 核心判定：R500 的 8读33写 与 主会话纯字节法、B 卡边界分类法的一致性
res["R500_8_33_reproduced_by_byte_mode"]=(byte_reads,byte_writes)==(8,33)
res["core_conclusion_stable"]=(res["cross_edges_zero"] and res["anchors_byte01"] and res["non_binary_are_register_not_imm"] and res["B_rmw_pairs"]>=1)
json.dump(res,open("_r501/main_recompute_B_final.json","w"),indent=2,ensure_ascii=False)
print(json.dumps(res,indent=2,ensure_ascii=False))
