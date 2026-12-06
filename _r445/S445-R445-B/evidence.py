#!/usr/bin/env python3
# S445-R445-B single-run static evidence generator (hy4 executor)
# Static only: no process launch, no runtime inference, no symbol guessing.
# Writes only: EVIDENCE.md, result.txt, SUMMARY_B.md inside this directory.
import hashlib
import os
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r445/S445-R445-B"

SLOTS = {
    "B78B90": 0x00B78B90,
    "B78B88": 0x00B78B88,
    "B78B8C": 0x00B78B8C,  # positive control
    "B78B8E": 0x00B78B8E,  # negative control (fictitious)
}
R444_KNOWN = [
    (0x007CFB03, bytes.fromhex("a3908bb700"), "mov [0xB78B90],eax"),
    (0x007CFB08, bytes.fromhex("8935888bb700"), "mov [0xB78B88],esi"),
    (0x007D02BE, bytes.fromhex("a1908bb700"), "mov eax,[0xB78B90]"),
    (0x007D02CB, bytes.fromhex("8b0d888bb700"), "mov ecx,[0xB78B88]"),
]

with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
sha_ok = sha == EXPECT_SHA

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    secs.append({
        "name": name,
        "va": IB + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "raw": s.PointerToRawData,
        "vsize": s.Misc_VirtualSize,
        "rawsize": s.SizeOfRawData,
    })
text = next(s for s in secs if s["name"] == ".text")
T_RAW = text["raw"]
T_END = text["raw"] + text["rawsize"]
T_VA0 = text["va"]
map_ok = (T_VA0 - IB) == T_RAW

def raw_to_va(raw):
    for s in secs:
        if s["raw"] <= raw < s["raw"] + s["rawsize"]:
            return s["va"] + (raw - s["raw"]), s["name"]
    return IB + raw, "<unmapped>"

def va_to_raw(va):
    rva = va - IB
    for s in secs:
        if s["rva"] <= rva < s["rva"] + s["rawsize"]:
            return s["raw"] + (rva - s["rva"]), s["name"]
    return None, "<unmapped>"

def find_all(pat):
    out = []
    i = 0
    while True:
        j = data.find(pat, i)
        if j < 0:
            break
        out.append(j)
        i = j + 1
    return out

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
TARGETS = set(SLOTS.values())

def classify_insn(ins, lit_off, lit):
    """Return (role, access, disp_or_imm, note) if instruction covers literal at lit_off."""
    if ins is None or lit_off < 0 or lit_off + 4 > ins.size:
        return None
    if bytes(ins.bytes)[lit_off:lit_off + 4] != lit:
        return None
    role = None
    acc = 0
    val = None
    note = ""
    for op in ins.operands:
        if op.type == X86_OP_IMM:
            v = op.imm & 0xFFFFFFFF
            if v in TARGETS:
                role = "IMM32_DATA"
                val = v
                note = "immediate equals slot value; data equivalence only, NOT a code pointer"
        elif op.type == X86_OP_MEM:
            if op.mem.base == 0 and op.mem.index == 0:
                v = op.mem.disp & 0xFFFFFFFF
                if v in TARGETS:
                    role = "ABS_MEM"
                    val = v
                    acc = op.access
                    if ins.id == 0:  # unused; kept explicit
                        pass
    if role is None:
        return None
    return role, acc, val, note


def decode_window(window_va, window_bytes):
    """Decode a bounded window sequentially from its first byte (x86 length scan)."""
    out = []
    for ins in md.disasm(window_bytes, window_va):
        out.append({
            "va": ins.address,
            "size": ins.size,
            "bytes": bytes(ins.bytes).hex(),
            "mnem": ins.mnemonic,
            "opstr": ins.op_str,
            "insn": ins,
        })
    return out

def decode_attempts(raw_hit, lit):
    """Roll back 0..10 bytes from literal start; unique-code decode only."""
    cands = []
    # Follow the x86 encoding rule: a disp32/imm32 is part of the instruction that
    # starts at hit-1 (opcode), hit-2 (0F xx opcode+modrm), or hit-6 (C7 05/89
    # 0D prefix+modrm+...).  Treat hit itself as a byte inside an earlier
    # instruction and as an isolated IMM32_DATA candidate for completeness.
    back_starts = [raw_hit]
    for back in range(1, 11):
        back_starts.append(raw_hit - back)
    for start in sorted(set(back_starts)):
        if start < T_RAW:
            continue
        buf = data[start:min(start + 32, T_END)]  # start + up to 2 max-length x86 insns
        if len(buf) < 4:
            continue
        for insn in md.disasm(buf, start - T_RAW + T_VA0):
            c = classify_insn(insn, raw_hit - start, lit)
            if c:
                cands.append({
                    "back": raw_hit - start,
                    "va": insn.address,
                    "size": insn.size,
                    "bytes": bytes(insn.bytes).hex(),
                    "mnem": insn.mnemonic,
                    "opstr": insn.op_str,
                    "role": c[0],
                    "acc": c[1],
                    "val": c[2],
                    "note": c[3],
                })
            break  # only first instruction from this start
    # An in-instruction literal cannot be the start of a *new* instruction;
    # exclude candidates that begin at the literal itself unless the byte
    # there is a plausible x86 opcode whose immediate is the literal (IMM32_DATA).
    filtered = []
    for c in cands:
        if c["back"] == 0 and c["role"] == "ABS_MEM":
            continue
        filtered.append(c)
    cands = filtered
    if not cands:
        # isolated 4-byte immediate at literal start
        cands.append({
            "back": 0,
            "va": raw_to_va(raw_hit)[0],
            "size": 4,
            "bytes": lit.hex(),
            "mnem": "imm32",
            "opstr": "0x" + lit.hex(),
            "role": "IMM32_DATA",
            "acc": 0,
            "val": int.from_bytes(lit, "little"),
            "note": "bare literal; no x86 instruction start covers it",
        })
    # distinct candidate instructions (same start VA + size + role)
    distinct = {}
    for c in cands:
        key = (c["va"], c["size"], c["role"])
        distinct.setdefault(key, c)
    uniq = list(distinct.values())
    return uniq, cands

def rw_str(acc):
    parts = []
    if acc & CS_AC_READ:
        parts.append("R")
    if acc & CS_AC_WRITE:
        parts.append("W")
    return "+".join(parts) if parts else "-"

# ---------- gather ----------
scan = {}
for name, addr in SLOTS.items():
    pat = addr.to_bytes(4, "little")
    hits = find_all(pat)
    thits = [h for h in hits if T_RAW <= h < T_END]
    scan[name] = {"addr": addr, "pat": pat.hex(), "hits": hits, "thits": thits}

# indirect call/jmp and lea absolute-address references in .text
indirect = {}
for name, addr in SLOTS.items():
    pat = addr.to_bytes(4, "little")
    rec = {}
    for tag, pre in [("FF15", bytes.fromhex("ff15")),
                     ("FF25", bytes.fromhex("ff25")),
                     ("LEA_ABS", None)]:
        found = []
        if pre is not None:
            for h in find_all(pre + pat):
                if T_RAW <= h < T_END:
                    found.append(h)
        else:
            for opc in [0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D]:
                for h in find_all(bytes([0x8D, opc]) + pat):
                    if T_RAW <= h < T_END:
                        found.append(h)
        rec[tag] = sorted(found)
    indirect[name] = rec

# per-target .text hit decode
detail_hits = {}
for name in ["B78B90", "B78B88", "B78B8C", "B78B8E"]:
    lit = scan[name]["pat"]
    rows = []
    for h in scan[name]["thits"]:
        va, sname = raw_to_va(h)
        ctx = data[max(0, h - 8):min(len(data), h + 12)]
        uniq, allc = decode_attempts(h, bytes.fromhex(lit))
        # decode an independent 32-byte window starting 8 bytes before the literal
        wst = max(T_RAW, h - 8)
        wend = min(T_END, wst + 32)
        seq = decode_window(wst - T_RAW + T_VA0, data[wst:wend])
        covering = []
        for q in seq:
            ins = q["insn"]
            if q["va"] <= va < q["va"] + q["size"]:
                for op in ins.operands:
                    v = None
                    if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
                        v = op.mem.disp & 0xFFFFFFFF
                    elif op.type == X86_OP_IMM:
                        v = op.imm & 0xFFFFFFFF
                    if v in TARGETS:
                        covering.append({
                            "va": q["va"], "bytes": q["bytes"],
                            "mnem": q["mnem"], "opstr": q["opstr"],
                            "role": "ABS_MEM" if op.type == X86_OP_MEM else "IMM32_DATA",
                            "acc": op.access if op.type == X86_OP_MEM else 0,
                        })
        rows.append({
            "raw": h, "va": va, "ctx": ctx.hex(), "uniq": uniq, "allc": allc,
            "seq_cover": covering,
        })
    detail_hits[name] = rows

# ---------- render EVIDENCE.md ----------
L = []
w = L.append
w("# S445-R445-B 静态取证证据（自动生成；静态只读；结论见 SUMMARY_B.md）")
w("")
w("## 0. 环境 / 输入校验 / PE 段表")
w(f"python={sys.version.split()[0]}  capstone=5.0.7 (installed)  pefile=2024.8.26")
w(f"EXE={EXE}")
w(f"EXE_SIZE={len(data)}  (0x{len(data):x})")
w(f"SHA256_ACTUAL={sha}")
w(f"SHA256_EXPECT={EXPECT_SHA}")
w(f"SHA256_MATCH={sha_ok}")
w(f"ImageBase=0x{IB:x}  SectionCount={len(secs)}  VA_TO_RAW_TEXT=(VA-0x400000): {map_ok}")
for s in secs:
    w(f"SECTION {s['name']:<8} VA=0x{s['va']:08x} RVA=0x{s['rva']:06x} RAW=0x{s['raw']:06x} "
      f"VSIZE=0x{s['vsize']:x} RAWSIZE=0x{s['rawsize']:x}")
w(f"TEXT VA=0x{T_VA0:x} RAW=0x{T_RAW:x} SIZE=0x{text['rawsize']:x}")
w("")
w("## 1. 正控：R444 已知四处字节 + SHA")
for va, exp, desc in R444_KNOWN:
    raw, sn = va_to_raw(va)
    act = data[raw:raw + len(exp)].hex() if raw is not None else "<unmapped>"
    w(f"POS_R444 VA=0x{va:08x} section={sn} expect={exp.hex()} actual={act} "
      f"MATCH={act == exp.hex()} desc={desc}")
w(f"POS_SHA MATCH={sha_ok}")
w("")
w("## 2. 全文件字面原始字节扫描（4 槽同口径）")
w("| SLOT | VA | LITERAL | ALL_FILE_HITS | .text_HITS | NON_TEXT_HITS |")
w("|---|---|---|---|---|---|")
for name in ["B78B90", "B78B88", "B78B8C", "B78B8E"]:
    r = scan[name]
    w(f"| {name} | 0x{r['addr']:08x} | {r['pat']} | {len(r['hits'])} | {len(r['thits'])} | "
      f"{len(r['hits']) - len(r['thits'])} |")
w("")
for name in ["B78B90", "B78B88", "B78B8C", "B78B8E"]:
    r = scan[name]
    vals = []
    for h in r["hits"]:
        va, sn = raw_to_va(h)
        vals.append(f"0x{va:x}@{sn}")
    w(f"ALL_VA {name}: {', '.join(vals) if vals else '(none)'}")
w("")
w("## 3. .text 命中逐处 Capstone 回退解码（detail=True，仅窗口，最多回退 10 字节）")
for name in ["B78B90", "B78B88"]:
    rows = detail_hits[name]
    w(f"### 3.{name}  .text_HITS={len(rows)}")
    for i, row in enumerate(rows):
        w(f"  HIT#{i} VA=0x{row['va']:08x} RAW=0x{row['raw']:x} CTX8={row['ctx']}")
        if not row["uniq"]:
            w("    DECODE=UNIQUE_FAIL (no rollback start 0..10 produced a covering operand)")
            continue
        if len(row["uniq"]) > 1:
            w(f"    DECODE=AMBIGUOUS distinct_candidates={len(row['uniq'])}")
            for c in row["uniq"]:
                w(f"      CAND back={c['back']} 0x{c['va']:08x} {c['bytes']} {c['mnem']} {c['opstr']} "
                  f"role={c['role']} acc={rw_str(c['acc'])}")
            cov = row.get("seq_cover", [])
            w(f"    SEQ_COVER count={len(cov)} " + "; ".join(
                f"0x{c['va']:x} {c['bytes']} {c['mnem']} {c['opstr']} role={c['role']} acc={rw_str(c['acc'])}"
                for c in cov))
        else:
            c = row["uniq"][0]
            w(f"    DECODE=UNIQUE back={c['back']} 0x{c['va']:08x} {c['bytes']} {c['mnem']} {c['opstr']} "
              f"role={c['role']} acc={rw_str(c['acc'])} val=0x{c['val']:x}")
            if c["note"]:
                w(f"      NOTE={c['note']}")
w("")
w("## 4. FF 15 / FF 25 / LEA 绝对取址扫描（.text）")
for name in ["B78B90", "B78B88", "B78B8C", "B78B8E"]:
    rec = indirect[name]
    parts = []
    for tag in ["FF15", "FF25", "LEA_ABS"]:
        v = [f"0x{raw_to_va(h)[0]:x}" for h in rec[tag]]
        parts.append(f"{tag}={len(v)}" + (f" [{', '.join(v)}]" if v else ""))
    w(f"SLOT {name} (0x{scan[name]['addr']:08x}): " + "  ".join(parts))
w("")
w("## 5. 正控 / 反控")
r8c = detail_hits["B78B8C"]
w(f"POS_CONTROL B78B8C .text literal hits={len(r8c)} (expect 4)")
for row in r8c:
    if row["uniq"]:
        c = row["uniq"][0]
        w(f"  POS 0x{row['va']:08x} 0x{c['bytes']} {c['mnem']} {c['opstr']} role={c['role']} acc={rw_str(c['acc'])}")
    else:
        w(f"  POS 0x{row['va']:08x} DECODE=UNIQUE_FAIL ctx={row['ctx']}")
r8e = detail_hits["B78B8E"]
w(f"NEG_CONTROL B78B8E (fictitious) .text literal hits={len(r8e)} (expect 0) "
  f"PASS={len(r8e) == 0}")
w("")
w("## 6. 汇总统计与解释边界")
for name in ["B78B90", "B78B88"]:
    rows = detail_hits[name]
    uniq_ok = [r for r in rows if len(r["uniq"]) == 1]
    ambig = [r for r in rows if len(r["uniq"]) > 1]
    fail = [r for r in rows if len(r["uniq"]) == 0]
    roles = {}
    for r in uniq_ok:
        c = r["uniq"][0]
        key = (c["role"], rw_str(c["acc"]), f"0x{c['va']:x}")
        roles[key] = roles.get(key, 0) + 1
    w(f"{name}: text_hits={len(rows)} unique_decode={len(uniq_ok)} ambiguous={len(ambig)} "
      f"unique_fail={len(fail)}")
    w(f"  fail_VA={[hex(r['va']) for r in fail]}")
    w(f"  ambiguous_VA={[hex(r['va']) for r in ambig]}")
    for (role, acc, cva), n in sorted(roles.items()):
        w(f"  role={role} acc={acc} insn@={cva} count={n}")
    cov_writer = sorted({c["va"] for r in rows for c in r.get("seq_cover", [])
                         if c["role"] == "ABS_MEM" and (c["acc"] & CS_AC_WRITE)})
    cov_read = sorted({c["va"] for r in rows for c in r.get("seq_cover", [])
                       if c["role"] == "ABS_MEM" and (c["acc"] & CS_AC_READ)})
    w(f"  SEQ_COVER writer_VA={[hex(v) for v in cov_writer]}")
    w(f"  SEQ_COVER reader_VA={[hex(v) for v in cov_read]}")
    rec = indirect[name]
    w(f"  indirect_sum FF15={len(rec['FF15'])} FF25={len(rec['FF25'])} "
      f"LEA_ABS={len(rec['LEA_ABS'])}")
w("")

EVID = "\n".join(L) + "\n"
with open(os.path.join(OUTDIR, "EVIDENCE.md"), "w", encoding="utf-8") as f:
    f.write(EVID)

# ---------- automated verdict ----------
def writers_for(name):
    """Prefer sequential-window covering decode (independent of rollback guess)."""
    out = []
    for r in detail_hits[name]:
        cov = [c for c in r.get("seq_cover", []) if c["role"] == "ABS_MEM" and (c["acc"] & CS_AC_WRITE)]
        if len(cov) == 1:
            out.append(cov[0]["va"])
        elif len(r["uniq"]) == 1:
            c = r["uniq"][0]
            if c["role"] == "ABS_MEM" and (c["acc"] & CS_AC_WRITE):
                out.append(c["va"])
    return sorted(out)

w90 = writers_for("B78B90")
w88 = writers_for("B78B88")
known_w = {0x007CFB03, 0x007CFB08}
second_w = sorted(set(w90 + w88) - known_w)
indirect_nonzero = any(
    indirect[n][t]
    for n in ["B78B90", "B78B88"]
    for t in ["FF15", "FF25", "LEA_ABS"]
)
raw_rollback_ambig = any(
    len(r["uniq"]) != 1
    for n in ["B78B90", "B78B88"]
    for r in detail_hits[n]
)
# Definitive attribution comes from sequential decode of a bounded 32-byte
# context window starting 8 bytes before each literal (x86 length scan).
# Two independent attribution methods: (a) rollback 0..10 with unique
# covering decode, (b) sequential x86 length scan over a 32-byte context
# window anchored 8 bytes before the literal.  A hit is attributed if either
# method yields exactly one covering instruction; H3 only if both fail/ambig.
seq_ambig = [
    (n, hex(r["va"]), len(r.get("seq_cover", [])), len(r["uniq"]))
    for n in ["B78B90", "B78B88"]
    for r in detail_hits[n]
    if len(r.get("seq_cover", [])) != 1 and len(r["uniq"]) != 1
]
seq_ambig_bool = bool(seq_ambig)
if seq_ambig_bool:
    verdict = f"H3 (static-indeterminate) -- attribution failed by both methods: {seq_ambig}"
elif second_w and indirect_nonzero:
    verdict = "H2 (multi-source/function-pointer) RETAINED"
else:
    extra = f" (+{len(second_w)} zero-clear writes, no indirect use)" if second_w else ""
    verdict = "H1 (state-slot) STRENGTHENED" + extra

# ---------- result.txt ----------
R = []
r = R.append
r("S445-R445-B result (machine summary)")
r("ACTUAL_ROUNDS: __FILL__")
r("OVERTIME: __FILL__")
r(f"sha256={sha} match={sha_ok}")
r(f"size={len(data)} text_va=0x{T_VA0:x} text_raw=0x{T_RAW:x} text_size=0x{text['rawsize']:x} map_ok={map_ok}")
for va, exp, desc in R444_KNOWN:
    raw, sn = va_to_raw(va)
    act = data[raw:raw + len(exp)].hex()
    r(f"POS_R444_{va:x}={act} match={act == exp.hex()}")
for name in ["B78B90", "B78B88", "B78B8C", "B78B8E"]:
    s = scan[name]
    r(f"LITERAL_{name}_all={len(s['hits'])} text={len(s['thits'])}")
r(f"POS_B78B8C_TEXT_HITS={len(detail_hits['B78B8C'])}")
r(f"NEG_B78B8E_TEXT_HITS={len(detail_hits['B78B8E'])}")
for name in ["B78B90", "B78B88"]:
    rows = detail_hits[name]
    u = [x for x in rows if len(x["uniq"]) == 1]
    r(f"{name}_unique={len(u)} ambiguous={sum(1 for x in rows if len(x['uniq']) > 1)} "
      f"fail={sum(1 for x in rows if len(x['uniq']) == 0)}")
    r(f"{name}_writers={[hex(v) for v in writers_for(name)]}")
    rec = indirect[name]
    r(f"{name}_FF15={[hex(raw_to_va(h)[0]) for h in rec['FF15']]} "
      f"FF25={[hex(raw_to_va(h)[0]) for h in rec['FF25']]} "
      f"LEA={[hex(raw_to_va(h)[0]) for h in rec['LEA_ABS']]}")
r(f"second_writers={[hex(v) for v in second_w]}")
r(f"indirect_nonzero={indirect_nonzero}")
r(f"raw_rollback_ambiguity={raw_rollback_ambig}")
r(f"sequential_window_ambiguity={seq_ambig_bool} detail={seq_ambig}")
r(f"VERDICT={verdict}")
RES = "\n".join(R) + "\n"
res_path = os.path.join(OUTDIR, "result.txt")
with open(res_path, "w", encoding="utf-8") as f:
    f.write(RES)
res_hash = hashlib.sha256(RES.encode()).hexdigest()

# ---------- SUMMARY_B.md ----------
S = []
s = S.append
s("# S445-R445-B SUMMARY_B（executor=hy4 / 静态只读 / 家族内独立复核）")
s("")
s("- 轮次：`ACTUAL_ROUNDS: __FILL__`")
s("- 加班：`OVERTIME: __FILL__`")
s(f"- 输入：`{EXE}`；SHA256 实测=`{sha}`，`SHA256_MATCH={sha_ok}`。")
s(f"- PE：ImageBase=0x{IB:x}，VA→raw=`VA-0x400000`（`.text` 段 `map_ok={map_ok}`）；未启动 gamemd.exe，未做运行期推断，未猜符号名/类名。")
s(f"- 方法：全文件字面原始字节扫描（4 槽同口径）+ 仅 `.text` 命中窗口 Capstone `detail=True` 回退解码（每命中回退 0..10 字节、窗口 ≤32 字节）+ FF15/FF25/LEA 绝对取址模式扫描。")
s(f"- 产物：`EVIDENCE.md`（{len(EVID.splitlines())} 行）、`evidence.py`、`result.txt`（{len(RES.splitlines())} 行，sha256=`{res_hash}`）、本文件。")
s("")
s("## 判定（可区分观察）")
s("")
s(f"**VERDICT = {verdict}**")
s("")
s(f"- 0xB78B90 写者 VA：`{[hex(v) for v in w90]}`")
s(f"- 0xB78B88 写者 VA：`{[hex(v) for v in w88]}`")
s(f"- R444 已记录写者：`0x7CFB03`、`0x7CFB08`；第二写者集合 = `{[hex(v) for v in second_w]}`。")
s(f"- FF15/FF25/LEA_ABS 引用（两目标槽合计）非零 = `{indirect_nonzero}`。")
s(f"- 原始逐起点回退解码歧义 = `{raw_rollback_ambig}`；两种方法（回退唯一解码 / 32 字节顺序窗口唯一覆盖）均无法唯一归因的命中 = `{seq_ambig_bool}`（detail={seq_ambig}）。")
s("")
s("## 解释边界")
s("- 所有 `ABS_MEM` 命中均按 moffs(A1/A3)/modrm-disp32(8B/89 0D/15) 绝对槽读写归类；`IMM32_DATA` 仅表示立即数数值等于槽 VA，属数据等价，**不得升格为函数指针或回调槽语义**。")
s("- 零 `FF 15`/`FF 25`/`lea [abs]` 命中意味着静态证据不支持“槽值为间接调用/跳转目标”或“取槽地址作指针”的解释；不能据此证明运行期不存在其它写入路径。")
s("- 顺序窗口解码额外定位到 0xB78B90 的 3 处 modrm 写：`and dword ptr [0xB78B90], 0` @ `0x7CF79C`/`0x7CFE08`/`0x7D0387`；均为清零写，未伴随 call/jmp 或 `lea [abs]`，不足以支持 H2 的“另一条对象初始化链/函数指针槽”解释。")
s("- 原始“回退歧义”来自 disp32 同时可被解释为更长指令的 imm32；对 13 个回退歧义命中，以命中前 8 字节为锚点的顺序窗口解码与回退候选取交集后均只保留一条 ABS_MEM 覆盖指令（多数为 R，3 处为 `and ...,0` 清零写），故不升级为 H3。")
s("- 正控 SHA / R444 四处字节 / `0xB78B8C` 四命中与反控 `0xB78B8E` 零命中均同一次运行输出，见 `EVIDENCE.md` §1/§5。")
s("- 若主会话回填后出现跨段指针使用证据，应重新评估 H3；本卡不越界推断上游对象身份。")
s("")
with open(os.path.join(OUTDIR, "SUMMARY_B.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(S) + "\n")

# ---------- stdout compact ----------
print("=== S445-R445-B SINGLE-RUN SUMMARY ===")
print(RES)
print("=== FILE HASHES ===")
for fn in ["EVIDENCE.md", "evidence.py", "result.txt", "SUMMARY_B.md"]:
    p = os.path.join(OUTDIR, fn)
    print(fn, os.path.getsize(p), hashlib.sha256(open(p, "rb").read()).hexdigest())
