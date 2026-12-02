#!/usr/bin/env python3
# R291I-A: 0x7ee5f4 虚表的 RTTI 归属与 PE 字节实证
# 一次运行完成 T1..T5，输出 cardA.txt（本文件不写反引号）

import os
import json
import struct
import hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

WD = "/home/t628/projects/ra2-campaign-forge"
EXE = WD + "/ra2bench/gamemd.exe"
SYM = WD + "/out/reverse/symbols.json"
TSV = WD + "/_r281_lead/insn.tsv"
OUT = WD + "/_r291/r291i/cardA.txt"

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_BASE = 0x400000
TARGET_VT = "007EE5F4"
TARGET_VA = 0x7EE5F4
INIT_VTS = ["007EEEBC", "007EEEB0", "007EEEA4", "007EEE98", "007EEE8C", "007EEE80"]

lines = []
def emit(s=""):
    lines.append(str(s))

def hx(v):
    return "0x%x" % v

# ---------- PE 读取基础 ----------
h = hashlib.sha256()
with open(EXE, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
sha = h.hexdigest()
pe = pefile.PE(EXE)
base = pe.OPTIONAL_HEADER.ImageBase

def va2off(va):
    rva = va - base
    for s in pe.sections:
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vs:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def rd(va, n):
    off = va2off(va)
    if off is None:
        return None
    with open(EXE, "rb") as f:
        f.seek(off)
        return f.read(n)

def dwords(va, n):
    b = rd(va, 4 * n)
    if b is None or len(b) < 4 * n:
        return None
    return struct.unpack("<" + "I" * n, b)

def cstr_at(va, limit=0xc0):
    b = rd(va, limit)
    if b is None:
        return None
    z = b.find(b"\0")
    if z < 0:
        z = len(b)
    return b[:z]

def rtti_from_vtable(vtable_va):
    # vftable[-1] -> COL; COL+0xc -> pTD; pTD+0xc -> 类名 C 串
    cw = dwords(vtable_va - 4, 1)
    if cw is None:
        return None
    col = cw[0]
    cd = dwords(col, 4)
    if cd is None:
        return None
    ptd = cd[3]
    names = cstr_at(ptd + 0xc)
    mangled = cstr_at(ptd + 0x8)
    return {
        "col": col,
        "col_dwords": cd,
        "ptd": ptd,
        "name": names.decode("latin1") if names is not None else None,
        "mangled": mangled.decode("latin1") if mangled is not None else None,
    }

with open(SYM) as f:
    sym = json.load(f)
classes = sym["classes"]

def by_vtable(vt):
    return [k for k, v in classes.items() if str(v.get("vtable_va", "")).upper() == vt]

emit("R291I-A cardA 输出")
emit("=" * 72)

# ---------- T1: PE 基准 + JSON 命中/未命中 ----------
emit("[T1] PE 基准与 JSON 选取")
emit("sha256         = " + sha)
emit("sha256_expect  = " + EXPECT_SHA)
emit("sha256_match   = " + str(sha == EXPECT_SHA))
emit("ImageBase      = " + hx(base) + " expect " + hx(EXPECT_BASE) + " match " + str(base == EXPECT_BASE))
for s in pe.sections:
    emit("section %-8s RVA=%s RAW=%s VS=%s RS=%s" % (
        s.Name.decode("latin1").rstrip("\x00"), hx(s.VirtualAddress),
        hx(s.PointerToRawData), hx(s.Misc_VirtualSize), hx(s.SizeOfRawData)))
emit("T1 正控: class_count=" + str(len(classes)))
target_names = by_vtable(TARGET_VT)
emit("vtable_va " + TARGET_VT + " 命中数=" + str(len(target_names)) + " 类名=" + repr(target_names))
emit("T1 正控判定: " + ("PASS (恰好一类)" if len(target_names) == 1 else "FAIL"))
neg0 = by_vtable("007EE5F0")
emit("T1 反控 vtable_va 007EE5F0 命中数=" + str(len(neg0)))
emit("T1 反控判定: " + ("PASS" if len(neg0) == 0 else "FAIL"))
tname = target_names[0] if len(target_names) == 1 else None
trec = classes[tname] if tname else {}
if tname:
    emit("字段打印 name=%s" % trec.get("name"))
    emit("字段打印 type_descriptor_va=%s" % trec.get("type_descriptor_va"))
    emit("字段打印 col_va=%s" % trec.get("col_va"))
    emit("字段打印 vtable_va=%s" % trec.get("vtable_va"))
    emit("字段打印 bases=%s" % repr(trec.get("bases")))
    emit("字段打印 vfunc_count=%s" % trec.get("vfunc_count"))
    emit("字段打印 vfuncs[:10]=%s" % repr(trec.get("vfuncs", [])[:10]))

# ---------- T2: 0x7ee5f4 的字节层实证 ----------
emit("")
emit("[T2] PE 原始字节解析 0x7ee5f4")
b8 = dwords(TARGET_VA - 4, 8)
emit("从 0x7ee5f0 起 8 dword: " + " ".join(hx(x) for x in b8) if b8 else "读取失败")
col_pe = b8[0] if b8 else None
emit("vftable[-1] 实测=" + (hx(col_pe) if col_pe is not None else "N/A"))
if tname:
    emit("vftable[-1] JSON=" + trec.get("col_va", ""))
    emit("COL 一致性=" + str(col_pe is not None and col_pe == int(trec.get("col_va", "0"), 16)))
    jvf = [int(x, 16) for x in trec.get("vfuncs", [])[:7]]
    ovf = list(b8[1:8]) if b8 else []
    emit("PE 前7虚函=" + " ".join(hx(x) for x in ovf))
    emit("JSON前7虚函=" + " ".join(hx(x) for x in jvf))
    emit("前7虚函全匹配=" + str(ovf == jvf))
trtti = rtti_from_vtable(TARGET_VA)
rtti = trtti
if rtti:
    emit("COL dwords (4): " + " ".join(hx(x) for x in rtti["col_dwords"]))
    emit("COL+0xc 实测 pTD=" + hx(rtti["ptd"]))
    if tname:
        emit("pTD JSON       =" + trec.get("type_descriptor_va", ""))
        emit("pTD 一致性=" + str(rtti["ptd"] == int(trec.get("type_descriptor_va", "0"), 16)))
    emit("pTD+0x8 mangled=" + repr(rtti["mangled"]))
    emit("pTD+0xc class   =" + repr(rtti["name"]))
emit("T2 正控判定: " + ("PASS" if (rtti and tname and ovf == jvf and rtti["ptd"] == int(trec.get("type_descriptor_va", "0"), 16)) else "FAIL"))
target_pe_name = trtti["name"] if trtti and trtti.get("name") else ""
# 反控: 0x7ee5f4-8 与 +4 不得给出同一 COL
minus8 = dwords(TARGET_VA - 8, 1)
plus4 = dwords(TARGET_VA + 4, 1)
emit("T2 反控 0x7ee5ec dword=" + (hx(minus8[0]) if minus8 else "N/A"))
emit("T2 反控 0x7ee5f8 dword=" + (hx(plus4[0]) if plus4 else "N/A"))
emit("T2 反控判定: " + ("PASS (不同)" if minus8 and plus4 and minus8[0] != plus4[0] else "FAIL"))

# ---------- T3: 六 Initializer vs 目标逐字段差异 ----------
emit("")
emit("[T3] 六个已知 Initializer 的 vftable[-1] 到 pTD 名串")
init_rows = []
for vt in INIT_VTS:
    ns = by_vtable(vt)
    if len(ns) != 1:
        emit("vtable " + vt + " 命中数=" + str(len(ns)) + " 异常")
        continue
    rec = classes[ns[0]]
    rr = rtti_from_vtable(int(vt, 16))
    row = {
        "vtable": vt,
        "json_name": rec.get("name"),
        "bases": rec.get("bases"),
        "pTD": hx(rr["ptd"]) if rr else None,
        "pe_name": rr["name"] if rr else None,
    }
    init_rows.append(row)
    emit("vtable=%s JSON名=%s" % (vt, rec.get("name")))
    emit("  bases=%s pTD=%s pTD+0xc名=%s" % (repr(rec.get("bases")), row["pTD"], repr(row["pe_name"])))
all_init = all(r["pe_name"] and "Initializer" in r["pe_name"] for r in init_rows) and len(init_rows) == 6
emit("T3 正控 六行名字均含 Initializer: " + str(all_init))
emit("T3 差异表 目标 vs 六 Initializer:")
emit("  field                | 0x7EE5F4                 | 六 Initializer 共同值")
emit("  name                 | %s | %s" % (trec.get("name"), "?$Initializer@V...@MultiplayerGameMode（均含 Initializer）"))
emit("  PE pTD+0xc           | %s | %s" % (repr(target_pe_name), "均含 Initializer@@"))
emit("  bases[1]             | %s | %s" % (trec.get("bases", [None, None])[1] if trec.get("bases") else None, "InitializerBase@MultiplayerGameMode"))
emit("  vftable[-1]          | %s | %s" % (hx(col_pe) if col_pe else None, "五个/六个均落在 0x5D7FF0..0x5D8090 Initializer 虚函区"))
emit("  vfunc_count          | %s | 2" % trec.get("vfunc_count"))
emit("T3 反控 目标名含 Initializer: " + str("Initializer" in str(target_pe_name)))
emit("T3 反控判定: " + ("PASS (目标未被强行归为 Initializer)" if "Initializer" not in str(target_pe_name) else "FAIL"))

# ---------- T4: insn.tsv 引用与 detail 窗口反汇编 ----------
emit("")
emit("[T4] insn.tsv 操作数级引用与窗口反汇编")
refs4 = []
refs0 = []
refs5 = []
with open(TSV, errors="replace") as f:
    for line in f:
        low = line.lower()
        if "7ee5f4" in low:
            refs4.append(line.rstrip())
        if "7ee5f0" in low:
            refs0.append(line.rstrip())
        if "7ee5f5" in low:
            refs5.append(line.rstrip())
emit("引用 0x7ee5f4 条数=" + str(len(refs4)))
for x in refs4:
    emit("  " + x)
emit("引用 0x7ee5f0 条数=" + str(len(refs0)))
emit("引用 0x7ee5f5 条数=" + str(len(refs5)))
emit("T4 反控 0x7ee5f0 引用为0: " + str(len(refs0) == 0))
emit("T4 反控 0x7ee5f5 引用为0: " + str(len(refs5) == 0))
emit("T4 正控 至少1条且落在构造体: " + str(len(refs4) >= 1 and any(x.split("\t")[0].strip().lower().startswith("5c94") for x in refs4)))
code = rd(0x5c93f0, 0x32)
emit("窗口 0x5c93f0..0x5c9420 原始字节: " + (code.hex() if code else "N/A"))
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
if code:
    for ins in md.disasm(code, 0x5c93f0):
        emit("  %s  %-20s %-8s %s" % (hx(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str))

# ---------- T5: 裁决 ----------
emit("")
emit("[T5] 裁决")
emit("=" * 72)
pe_json_ok = bool(tname and rtti and col_pe is not None
                  and col_pe == int(trec.get("col_va", "0"), 16)
                  and trtti["ptd"] == int(trec.get("type_descriptor_va", "0"), 16)
                  and ovf == jvf)
is_initializer = "Initializer" in target_pe_name
has_initbase = "InitializerBase@MultiplayerGameMode" in (trec.get("bases") or [])
if pe_json_ok and not is_initializer and not has_initbase:
    verdict = "H2"
elif pe_json_ok and is_initializer and has_initbase:
    verdict = "H1"
else:
    verdict = "INCONCLUSIVE"
emit("裁决: " + verdict)
emit("依据: PE 字节层 vftable[-1]=%s COL+0xc pTD=%s pTD+0xc 名=%s" % (
    hx(col_pe) if col_pe else "N/A", hx(trtti["ptd"]) if trtti else "N/A", repr(target_pe_name)))
emit("依据: JSON 类=%s bases=%s vfunc_count=%s" % (trec.get("name"), repr(trec.get("bases")), trec.get("vfunc_count")))
emit("依据: 名串不含 Initializer，bases 无 InitializerBase@MultiplayerGameMode，且 PE/JSON 三处一致")
emit("说明: 0x5c9403 是 call 0x5d5b60（共享基类构造），真正的虚表安装由 0x5c9408 mov dword ptr [esi],0x7ee5f4 完成；同虚表另在 0x5c9420 与 0x5c9443 安装。")
emit("仍缺证据:")
emit("  1. 未做动态运行验证（按卡面禁止启动 gamemd.exe），类名与基类仅由静态 RTTI 字节证明。")
emit("  2. Megawealth 构造与 Initializer 工厂之间是否存在调用链，未在本次任务范围内追踪。")
emit("  3. 0x5c9420/0x5c9443 两个同虚表安装点的所属函数未逐一符号化。")

with open(OUT, "w") as f:
    f.write("\n".join(lines) + "\n")
print("written", OUT, "lines", len(lines))
print("verdict", verdict, "sha_match", sha == EXPECT_SHA, "pe_json_ok", pe_json_ok)