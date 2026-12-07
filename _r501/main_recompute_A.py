#!/usr/bin/env python3
"""主会话独立复算 A 卡关键数字（规则 D）。不 import 子代理脚本，从原始字节重算。"""
import hashlib, json, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
raw = open(EXE, "rb").read()
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
sha = hashlib.sha256(raw).hexdigest()

def off(va): return pe.get_offset_from_rva(va - IB)
def rb(va, n): return raw[off(va):off(va)+n]

results = {}
results["sha256"] = sha
results["size"] = len(raw)
results["imagebase"] = hex(IB)

# 锚点字节
checks = {}
for va, exp in [(0x4af277, "8b016a01ff10"), (0x4af292, "c23800"), (0x4aed70, "81ec94000000")]:
    b = rb(va, len(exp)//2)
    checks[hex(va)] = {"bytes": b.hex(), "expected": exp, "ok": b.hex() == exp}
results["anchors"] = checks

# E8 全段 64KB 分块 lite 扫描 -> 0x4aed70
text = pe.sections[0]
tva = IB + text.VirtualAddress
tsz = text.Misc_VirtualSize
md = Cs(CS_ARCH_X86, CS_MODE_32)
target = 0x4AED70
inbounds = []
chunk = 64 * 1024
pos = 0
while pos < tsz:
    n = min(chunk, tsz - pos)
    code = raw[off(tva + pos):off(tva + pos) + n]
    for (addr, sz, mn, op) in md.disasm_lite(code, tva + pos):
        if mn == "call" and op.startswith("0x"):
            try:
                dest = int(op, 16)
                if dest == target:
                    inbounds.append(addr)
            except ValueError:
                pass
    pos += n
results["e8_inbound_count"] = len(inbounds)
results["e8_inbound_addrs"] = [hex(a) for a in inbounds]

# 负控：错锚 +1/+2 与 deadbeef 入站为 0
for label, tgt in [("wrong_plus1", target+1), ("wrong_plus2", target+2), ("deadbeef", 0xDEADBEEF)]:
    cnt = 0
    pos = 0
    while pos < tsz:
        n = min(chunk, tsz - pos)
        code = raw[off(tva + pos):off(tva + pos) + n]
        for (addr, sz, mn, op) in md.disasm_lite(code, tva + pos):
            if mn == "call" and op.startswith("0x"):
                try:
                    if int(op, 16) == tgt: cnt += 1
                except ValueError: pass
        pos += n
    results["neg_" + label] = cnt

# 从 0x4af240 线性 detail 到 0x4af27b，找末次写 ecx
md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True
start, end = 0x4AF240, 0x4AF280
code = rb(start, end - start)
last_ecx_write = None
seq = []
for ins in md2.disasm(code, start):
    seq.append((hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str))
    if ins.address >= 0x4AF277: break
    # 简判：op_str 以 ecx 开头且是 mov/lea 等写目标
    if ins.mnemonic in ("mov","lea","pop","xor","add","sub") and ins.op_str.startswith("ecx"):
        last_ecx_write = (hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str)
results["last_ecx_write_before_0x4af277"] = last_ecx_write
results["decode_0x4af240_0x4af27b"] = seq

# call [eax] 解码
call_ins = None
for ins in md2.disasm(rb(0x4AF277, 16), 0x4AF277):
    if ins.address == 0x4AF27B:
        call_ins = {"addr": hex(ins.address), "bytes": ins.bytes.hex(), "op": ins.mnemonic, "op_str": ins.op_str}
        break
results["call_eax"] = call_ins

# 校验 A 卡声明
a = json.load(open("_r501/cardA/evidence.json"))
ac = a.get("analysis_conclusion", {})
claims = {
    "sha_match": sha == a.get("meta",{}).get("sha256", sha),
    "e8_count_match": len(inbounds) == 9,
    "last_ecx_match": last_ecx_write is not None and last_ecx_write[0] == "0x4af26e",
    "call_eax_match": call_ins is not None and call_ins["op_str"] == "dword ptr [eax]",
    "anchors_ok": all(v["ok"] for v in checks.values()),
    "neg_controls_zero": results["neg_wrong_plus1"] == results["neg_wrong_plus2"] == results["neg_deadbeef"] == 0,
}
results["claims"] = claims
results["pass"] = all(claims.values())

with open("_r501/main_recompute_A.json","w") as f:
    json.dump(results, f, indent=2, ensure_ascii=False)
print(json.dumps({"pass": results["pass"], "claims": claims,
                  "e8_count": len(inbounds), "e8_addrs": [hex(x) for x in inbounds],
                  "last_ecx": last_ecx_write, "call": call_ins,
                  "neg": {k:v for k,v in results.items() if k.startswith("neg_")}},
                 indent=2, ensure_ascii=False))
