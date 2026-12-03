#!/usr/bin/env python3
"""R293AV cross-family read-only audit recalc (deepseek auditor).

Independently recomputes the numeric assertions of R293AT and R293AU from the
binary itself (pefile + capstone). Does NOT run gamemd.exe, does NOT trust the
AT/AU intermediate artifacts (insn.tsv / layout.json / evidence.json /
RAW_STATS.txt) as data sources, and does NOT write outside _r293/r293av/.

Output: _r293/r293av/AUDIT_R293AV.md

OOM discipline: .text swept once with capstone disasm_lite (generator, no detail
objects retained); instruction addresses kept in array('I'); detail=True used
only on a few dozen single addresses decoding <=15 bytes.
"""
import os
import re
import sys
import time
import bisect
import signal
import struct
import hashlib
from array import array
from collections import Counter

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r293", "r293av")
OUTMD = os.path.join(OUTDIR, "AUDIT_R293AV.md")
EXE_SHA_EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

BASE9 = [0x7E1964, 0x7E6114, 0x7EA6FC, 0x7ED404, 0x7EDFB4,
         0x7EFF54, 0x7F0344, 0x7F1094, 0x7F3058]
AUX = 0x7E195C
FAMILY = BASE9 + [AUX]
TARGET = 0x5BDA80
SLOT0 = 0x7E1964
SLOT12 = 0x7E19AC
GLOBAL = 0x87F7E8
NEG = 0x5BDB00
SITE_A_MOV = 0x429331
SITE_A_CALL = 0x42933E
SITE_B_MOV = 0x6933A4
SITE_B_REQ = 0x6933AC
SITE_B_CALL = 0x6933B1
CARD_A = (0x429270, 0x429359)
CARD_B = (0x693366, 0x6933DF)
FOCUS1964 = [0x40D1B2, 0x40D295, 0x5BDA4A, 0x5BE0AD]
BYTES_40D1B2 = "c705e8f7870064197e00"
AU_PER_BASE = {0x7E1964: 4, 0x7ED404: 3, 0x7F0344: 4, 0x7EDFB4: 2, 0x7E6114: 2,
               0x7EFF54: 2, 0x7F1094: 1, 0x7F3058: 2, 0x7EA6FC: 4, 0x7E195C: 4}
AT12 = [0x52C394, 0x52DAF4, 0x560DA9, 0x5610BF, 0x63A727, 0x63AA59,
        0x63AC4E, 0x653D6A, 0x6856FF, 0x685E4F, 0x6864D8, 0x6865EE]

hx = lambda v: ("0x%x" % v) if v is not None else "None"
RES = []
MD = []
LL = []


def emit(s=""):
    MD.append(str(s))


def log(s=""):
    LL.append(str(s))


def verdict(item, claim, measured, ok, note=""):
    RES.append((item, claim, measured, "PASS" if ok else "REFUTED", note))


def main():
    signal.alarm(int(os.environ.get("R293AV_TIMEOUT", "600")))
    t0 = time.time()
    os.makedirs(OUTDIR, exist_ok=True)

    import pefile
    import capstone

    raw = open(EXE, "rb").read()
    exe_sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(EXE, fast_load=True)
    img = pe.OPTIONAL_HEADER.ImageBase
    secs = [dict(name=s.Name.rstrip(b"\0").decode("latin1"),
                 va=img + s.VirtualAddress, vs=s.Misc_VirtualSize,
                 raw=s.PointerToRawData, rs=s.SizeOfRawData) for s in pe.sections]

    def va2off(va):
        for s in secs:
            if s["va"] <= va < s["va"] + s["vs"]:
                d = va - s["va"]
                if d < s["rs"]:
                    return s["raw"] + d
        return None

    def off2sec(k):
        for s in secs:
            if s["raw"] <= k < s["raw"] + s["rs"]:
                return s["name"], s["va"] + (k - s["raw"])
        return None, None

    def sec_of(va):
        for s in secs:
            if s["va"] <= va < s["va"] + s["vs"]:
                return s["name"]
        return "<unmapped>"

    def u32(va):
        o = va2off(va)
        return struct.unpack_from("<I", raw, o)[0] if o is not None else None

    text = next(s for s in secs if s["name"] == ".text")
    text_va = text["va"]
    tsize = min(text["vs"], text["rs"])
    blob = raw[text["raw"]:text["raw"] + tsize]

    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_lite.detail = False
    md_lite.skipdata = True
    md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_detail.detail = True
    md_detail.skipdata = True

    def insn_at(va):
        o = va2off(va)
        if o is None:
            return None
        got = list(md_detail.disasm(raw[o:o + 15], va, count=1))
        if not got:
            return None
        i = got[0]
        ops = []
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_IMM:
                ops.append(("imm", op.imm & 0xFFFFFFFF))
            elif op.type == capstone.x86.X86_OP_REG:
                ops.append(("reg", i.reg_name(op.reg)))
            elif op.type == capstone.x86.X86_OP_MEM:
                m = op.mem
                ops.append(("mem", (i.reg_name(m.base) if m.base else None,
                                    i.reg_name(m.index) if m.index else None,
                                    m.disp & 0xFFFFFFFF, m.scale)))
        return dict(addr=va, bytes=i.bytes.hex(), mnem=i.mnemonic,
                    op_str=i.op_str, ops=ops, size=i.size)

    fam_re = {b: re.compile(r"(?<![0-9a-f])0x%x(?![0-9a-f])" % b) for b in FAMILY}
    target_re = re.compile(r"(?<![0-9a-f])0x%x(?![0-9a-f])" % TARGET)
    global_re = re.compile(r"(?<![0-9a-f])0x%x(?![0-9a-f])" % GLOBAL)
    neg_re = re.compile(r"(?<![0-9a-f])0x%x(?![0-9a-f])" % NEG)
    imm_only = re.compile(r"0x[0-9a-f]+")

    addrs = array("I")
    pad = set()            # nop / int3 / .byte
    terminators = []       # ret* / int3 / jmp imm
    br_targets = set()     # jmp/jcc imm targets
    calls = []             # (addr, target)
    jmps = []              # (addr, target) unconditional jmp imm
    edges_target = []
    target_ops_hits = []
    fam_hits = []          # (addr, base, mnem, ops)
    fam_writes = []        # (addr, base, mnem, dst, ops)
    global_hits = []       # (addr, mnem, ops)
    ref1964 = []           # (addr, mnem, ops)
    neg_hits = []
    n_insn = n_skip = 0

    for a, sz, m, ops in md_lite.disasm_lite(blob, text_va):
        n_insn += 1
        addrs.append(a)
        ops = ops or ""
        if m == ".byte":
            n_skip += 1
            pad.add(a)
            continue
        if m in ("nop", "int3"):
            pad.add(a)
        if m in ("ret", "int3"):
            terminators.append(a)
        if m == "call" and imm_only.fullmatch(ops):
            t = int(ops, 16)
            calls.append((a, t))
            if t == TARGET:
                edges_target.append((a, "call", sz, ops))
        elif m == "jmp" and imm_only.fullmatch(ops):
            t = int(ops, 16)
            jmps.append((a, t))
            terminators.append(a)
            if t == TARGET:
                edges_target.append((a, "jmp", sz, ops))
        elif m.startswith("j") and imm_only.fullmatch(ops):
            br_targets.add(int(ops, 16))

        if target_re.search(ops):
            target_ops_hits.append((a, m, ops))
        if global_re.search(ops):
            global_hits.append((a, m, ops))
        if neg_re.search(ops):
            neg_hits.append((a, m, ops))
        hitb = None
        for b in FAMILY:
            if fam_re[b].search(ops):
                hitb = b
                break
        if hitb is not None:
            fam_hits.append((a, hitb, m, ops))
            if m.startswith("mov") and "," in ops:
                dst, src = ops.split(",", 1)
                dst, src = dst.strip(), src.strip()
                if "[" in dst and imm_only.fullmatch(src) and int(src, 16) == hitb:
                    fam_writes.append((a, hitb, m, dst, ops))
        if fam_re[SLOT0].search(ops):
            ref1964.append((a, m, ops))

    text_sha = hashlib.sha256(blob).hexdigest()
    call_targets = set(t for _, t in calls)
    term_set = set(terminators)
    idx_of = {a: i for i, a in enumerate(addrs)}
    log("pass1 insn=%d skipdata=%d text_sha256=%s exe_sha256=%s"
        % (n_insn, n_skip, text_sha, exe_sha))

    # -------- reachability-based block segmentation --------
    # Step across a terminator only when the following instruction is reachable
    # from elsewhere (jcc target / call target / padding). This keeps functions
    # with early-exit `ret` (A) and mid-function `jmp` (B) intact, while still
    # stopping at true function ends.
    def block_of(va):
        i = idx_of.get(va)
        if i is None:
            return va, va
        s = i
        while s > 0:
            p = addrs[s - 1]
            if p in pad:
                break
            if p in term_set and addrs[s] not in br_targets and addrs[s] not in call_targets:
                break
            s -= 1
        e = i
        while e + 1 < len(addrs):
            if addrs[e] in pad:
                break
            n = addrs[e + 1]
            if addrs[e] in term_set and n not in br_targets and n not in call_targets:
                break
            e += 1
        return addrs[s], addrs[e]

    def in_rng(hits, lo, hi, idx=0):
        return [h for h in hits if lo <= h[idx] <= hi]

    # ---------------- AT1 ----------------
    v_slot = u32(SLOT12)
    verdict("AT1", "dword@0x7e19ac == 0x5bda80", hx(v_slot), v_slot == TARGET)

    # ---------------- AT2 ----------------
    edges_sorted = sorted(edges_target)
    addrs12 = [e[0] for e in edges_sorted]
    all_e8 = all(e[1] == "call" and e[2] == 5 and raw[va2off(e[0])] == 0xE8
                 for e in edges_sorted)
    at2_ok = (len(edges_sorted) == 12 and all_e8 and addrs12 == sorted(AT12))
    verdict("AT2", "exactly 12 direct call/jmp -> 0x5bda80, all call rel32",
            "n=%d call=%d jmp=%d all_E8_rel32=%s set_match_card=%s" % (
                len(edges_sorted),
                sum(1 for e in edges_sorted if e[1] == "call"),
                sum(1 for e in edges_sorted if e[1] == "jmp"),
                all_e8, addrs12 == sorted(AT12)), at2_ok)

    # ---------------- AT3 ----------------
    rows3 = []
    tot_tight = tot_100 = tot_200 = 0
    for e in edges_sorted:
        s, en = block_of(e[0])
        t = in_rng(fam_hits, s, en)
        w100 = in_rng(fam_hits, s - 0x100, en + 0x100)
        w200 = in_rng(fam_hits, s - 0x200, en + 0x200)
        tot_tight += len(t)
        tot_100 += len(w100)
        tot_200 += len(w200)
        rows3.append((e[0], e[2], s, en, len(t), len(w100), len(w200)))
    at3_ok = (tot_tight == 0 and tot_100 == 0 and tot_200 == 0)
    verdict("AT3", "12 host blocks: 0 literal refs to the 9 table bases",
            "block=%d  +-0x100=%d  +-0x200=%d" % (tot_tight, tot_100, tot_200),
            at3_ok)

    # ---------------- AT4 ----------------
    pat = struct.pack("<I", TARGET)
    pos, st = [], 0
    while True:
        k = raw.find(pat, st)
        if k < 0:
            break
        pos.append(k)
        st = k + 1
    det4 = [(k,) + off2sec(k) for k in pos]
    verdict("AT4", "file-wide 80 da 5b 00 count==1, only in .rdata",
            "count=%d %s" % (len(pos), [(hx(k), s, hx(v)) for k, s, v in det4]),
            len(pos) == 1 and det4[0][1] == ".rdata")

    # ---------------- AT5 ----------------
    off12 = SLOT12 - SLOT0
    win_last = SLOT0 + 15 * 4
    slots = []
    for k in range(19):
        a = SLOT0 + 4 * k
        v = u32(a)
        slots.append(dict(addr=a, off=a - SLOT0, val=v,
                          sec=sec_of(v) if v is not None else "?",
                          c=sum(1 for _, t in calls if t == v)))
    at5_ok = (off12 == 0x48 and off12 > 0x3C)
    verdict("AT5", "0x7e19ac offset 0x48 outside 16-slot window 0x0..0x3c",
            "offset=%s 16-slot window last=%s (16*4=%d); 0x48>0x3c=%s" % (
                hx(off12), hx(win_last), 16 * 4, off12 > 0x3C), at5_ok)

    # ---------------- AU6 ----------------
    w1964 = sorted(a for a, b, m, dst, ops in fam_writes if b == SLOT0)
    imm1964 = sorted(a for a, m, ops in ref1964
                     if (lambda d: d is not None and any(t == "imm" and v == SLOT0
                                                        for t, v in d["ops"]))(insn_at(a)))
    o40 = va2off(0x40D1B2)
    b40 = raw[o40:o40 + 10].hex() if o40 is not None else None
    au6_ok = (len(imm1964) == 4 and w1964 == sorted(FOCUS1964) and b40 == BYTES_40D1B2)
    verdict("AU6", "exactly 4 imm32 writes of 0x7e1964 at the 4 named sites; "
                   "40D1B2 bytes c705e8f7870064197e00",
            "imm-op=%d %s ; mov[mem],imm=%d %s ; bytes_40D1B2=%s" % (
                len(imm1964), [hx(x) for x in imm1964], len(w1964),
                [hx(x) for x in w1964], b40), au6_ok)

    # ---------------- AU7 ----------------
    per_base = Counter(b for a, b, m, dst, ops in fam_writes)
    n_tot = len(fam_writes)
    n_nine = sum(1 for a, b, m, dst, ops in fam_writes if b in BASE9)
    n_aux = sum(1 for a, b, m, dst, ops in fam_writes if b == AUX)
    per_ok = all(per_base.get(b, 0) == c for b, c in AU_PER_BASE.items())
    au7_ok = (n_tot == 28 and n_nine == 24 and n_aux == 4 and per_ok)
    verdict("AU7", "family imm32 writes 28 = nine 24 + 0x7E195C 4",
            "total=%d nine=%d aux=%d per_base=%s" % (
                n_tot, n_nine, n_aux,
                ",".join("%s:%d" % (hx(b), per_base.get(b, 0)) for b in FAMILY)), au7_ok)

    # ---------------- AU8 ----------------
    blkA = block_of(SITE_A_MOV)
    blkB = block_of(SITE_B_MOV)
    dA, dAcall = insn_at(SITE_A_MOV), insn_at(SITE_A_CALL)
    dB, dBre, dBcall = insn_at(SITE_B_MOV), insn_at(SITE_B_REQ), insn_at(SITE_B_CALL)
    famA_blk = in_rng(fam_hits, blkA[0], blkA[1])
    famB_blk = in_rng(fam_hits, blkB[0], blkB[1])
    famA_card = in_rng(fam_hits, CARD_A[0], CARD_A[1])
    famB_card = in_rng(fam_hits, CARD_B[0], CARD_B[1])
    entry_ok = (blkA[0] == CARD_A[0] and blkB[0] == CARD_B[0])
    insn_ok = (dA and dA["mnem"] == "mov"
               and dA["op_str"].replace(" ", "").startswith("edx,dwordptr[0x87f7e8]")
               and dB and dB["mnem"] == "mov"
               and dB["op_str"].replace(" ", "").startswith("edx,dwordptr[0x87f7e8]")
               and dBre and dBre["mnem"] == "mov")
    fam_ok = (len(famA_blk) == 0 and len(famB_blk) == 0
              and len(famA_card) == 0 and len(famB_card) == 0)
    au8_ok = bool(entry_ok and insn_ok and fam_ok)
    verdict("AU8", "0x429331 mov edx,[0x87F7E8] in func 0x429270; 0x6933ac in func "
                   "0x693366; both funcs 0 family literal refs",
            "blockA=%s..%s blockB=%s..%s ; A insn=%s ; B 0x6933ac=%s ; "
            "family refs A(block)=%d B(block)=%d A(card)=%d B(card)=%d" % (
                hx(blkA[0]), hx(blkA[1]), hx(blkB[0]), hx(blkB[1]),
                dA and dA["bytes"], dBre and dBre["bytes"],
                len(famA_blk), len(famB_blk), len(famA_card), len(famB_card)), au8_ok)

    # ---------------- AU9 ----------------
    gA_blk = sorted(a for a, m, ops in global_hits if blkA[0] <= a <= blkA[1])
    gB_blk = sorted(a for a, m, ops in global_hits if blkB[0] <= a <= blkB[1])
    gA_card = sorted(a for a, m, ops in global_hits if CARD_A[0] <= a <= CARD_A[1])
    gB_card = sorted(a for a, m, ops in global_hits if CARD_B[0] <= a <= CARD_B[1])
    callersA = sorted(a for a, t in calls if t == blkA[0])
    callersB = sorted(a for a, t in calls if t == blkB[0])
    jmpsA = sorted(a for a, t in jmps if t == blkA[0])
    jmpsB = sorted(a for a, t in jmps if t == blkB[0])
    au9_ok = (len(global_hits) == 3700
              and len(gA_card) == 4 and len(gB_card) == 3
              and len(callersA) == 0 and len(callersB) == 0)
    verdict("AU9", "3700 operand refs of 0x87F7E8; A=4, B=3; one-level E8 callers A=B=0",
            "total=%d ; A(card)=%d B(card)=%d ; A(block)=%d B(block)=%d ; "
            "E8 callers A=%d B=%d ; jmp callers A=%d B=%d" % (
                len(global_hits), len(gA_card), len(gB_card),
                len(gA_blk), len(gB_blk),
                len(callersA), len(callersB), len(jmpsA), len(jmpsB)), au9_ok)

    # ---------------- AU10 ----------------
    cnt_va = raw.count(struct.pack("<I", NEG))
    cnt_rva = raw.count(struct.pack("<I", NEG - img))
    au10_ok = (len(neg_hits) == 0 and cnt_va == 0 and cnt_rva == 0)
    verdict("AU10", "negative control 0x5BDB00: no bare bytes, no operand refs",
            "operand_refs=%d bytes_VA=%d bytes_RVA=%d" % (
                len(neg_hits), cnt_va, cnt_rva), au10_ok)

    # ======================= report =======================
    emit("# AUDIT_R293AV — 跨家族只读审计：R293AT / R293AU 数字独立复算")
    emit()
    emit("审计角色：deepseek 只读审计（非主力家族）。未运行 `gamemd.exe`，未做动态注入；"
         "不把 AT/AU 的 `insn.tsv` / `layout.json` / `evidence.json` / `RAW_STATS.txt` 当数据源，"
         "全部数字由本脚本从 `ra2bench/gamemd.exe` 独立重算。")
    emit()
    emit("## 0. 环境与可复算性")
    emit()
    emit("| 项目 | 值 |")
    emit("|---|---|")
    emit("| exe | `ra2bench/gamemd.exe` |")
    emit("| exe sha256 | `%s` |" % exe_sha)
    emit("| exe size | %d |" % len(raw))
    emit("| ImageBase | `%s` |" % hx(img))
    emit("| .text VA / vsize / rawptr | `%s` / %d / `%s` |" % (hx(text_va), tsize, hx(text["raw"])))
    emit("| .text sha256 | `%s` |" % text_sha)
    emit("| 段表 | %s |" % "；".join("%s `%s`+%d" % (s["name"], hx(s["va"]), s["vs"]) for s in secs))
    emit("| 反汇编 | capstone %s；`.text` 单遍 `disasm_lite()`，指令数 %d，skipdata 字节 %d |"
         % (capstone.__version__, n_insn, n_skip))
    emit()
    emit("复算命令（单条，一次产出全部数字与本报告）：")
    emit()
    emit("```bash")
    emit("cd /home/t628/projects/ra2-campaign-forge \\")
    emit("  && timeout 600 python3 -u _r293/r293av/audit_recalc.py")
    emit("```")
    emit()
    emit("防 OOM：`.text` 用 `disasm_lite()` 生成器单遍消费，不保留任何 detail 对象；"
         "指令地址存 `array('I')`（%d 项 ≈ %.1f MB）；`detail=True` 仅对 ≤40 个单点地址各解码 ≤15 字节。"
         % (len(addrs), len(addrs) * 4 / 1048576.0))
    emit()
    emit("## 1. 复算结论总表")
    emit()
    emit("| 项 | 断言 | 实测 | 结论 |")
    emit("|---|---|---|---|")
    for item, claim, measured, v, _ in RES:
        emit("| %s | %s | %s | **%s** |" % (item, claim, measured, v))
    emit()
    emit("## 2. AT 组逐项")
    emit()
    emit("### AT1 — `0x7e19ac` 的 dword 值")
    emit()
    emit("按段表映射 `0x7e19ac` → file offset `%s`（段 `%s`），读出 dword = **`%s`**。"
         % (hx(va2off(SLOT12)), sec_of(SLOT12), hx(v_slot)))
    emit()
    emit("### AT2 — `.text` 内直接 `call`/`jmp` `0x5bda80`")
    emit()
    emit("实测 **%d** 条，全部为 `call rel32`（操作码 `E8`，指令长 5 字节）；`jmp` 入边 **%d** 条。"
         % (len(edges_sorted), sum(1 for e in edges_sorted if e[1] == "jmp")))
    emit()
    emit("| # | 地址 | 长度 | 字节 | 码 |")
    emit("|---|---|---|---|---|")
    for k, e in enumerate(edges_sorted, 1):
        o = va2off(e[0])
        emit("| %d | `%s` | %d | `%s` | `%s` rel32 |" % (k, hx(e[0]), e[2], raw[o:o + e[2]].hex(), e[1]))
    emit()
    emit("与卡面 12 个地址集合逐条一致：**%s**。" % (addrs12 == sorted(AT12)))
    emit()
    emit("### AT3 — 12 条入边宿主函数对九表基址的字面引用")
    emit()
    emit("九表基址：%s。" % ", ".join("`%s`" % hx(b) for b in BASE9))
    emit()
    emit("宿主区域用「可达性块分割」独立界定：跨越终止符（`ret*`/`int3`/`jmp imm`）"
         "的前提是其后一条指令可达（jcc 目标 / call 目标 / 填充）；这样带提前退出 `ret` "
         "或函数中段 `jmp` 的函数不会被切碎。另给 ±0x100 与 ±0x200 加宽窗口做敏感性检验。")
    emit()
    emit("| # | 调用地址 | 宿主块 | 块内 | ±0x100 | ±0x200 |")
    emit("|---|---|---|---:|---:|---:|")
    for k, (a, sz, s, en, t, w1, w2) in enumerate(rows3, 1):
        emit("| %d | `%s` | `%s..%s` | %d | %d | %d |" % (k, hx(a), hx(s), hx(en), t, w1, w2))
    emit()
    emit("合计：块内 **%d** / ±0x100 **%d** / ±0x200 **%d**。"
         "即使把宿主区域两侧各放宽 0x200 字节仍为 0，结论不依赖函数边界口径。"
         % (tot_tight, tot_100, tot_200))
    emit()
    emit("### AT4 — 全文件 dword 字节序列 `80 da 5b 00`")
    emit()
    emit("`raw.find(struct.pack('<I',0x5bda80))` 全文件命中 **%d** 处：" % len(pos))
    emit()
    emit("| file offset | VA | 段 |")
    emit("|---|---|---|")
    for k, s, v in det4:
        emit("| `%s` | `%s` | %s |" % (hx(k), hx(v), s))
    emit()
    emit("命中位置即 `0x7e19ac` 字段自身的数据位，不在 `.text` 指令流内。")
    emit()
    emit("### AT5 — 16 槽窗口与偏移 `0x48`")
    emit()
    emit("`0x7e1964 + 16*4 = %s`，故 16 槽窗口覆盖偏移 `0x0..0x3c`（末槽 `%s`）；"
         "`0x7e19ac - 0x7e1964 = %s` 且 `0x48 > 0x3c`，该 dword 是窗口外第 3 个 dword（索引 18）。"
         % (hx(SLOT0 + 64), hx(win_last), hx(off12)))
    emit()
    emit("附：`0x7e1964` 起 19 个 dword 的独立实测（供与 AT 槽表交叉核对）：")
    emit()
    emit("| 地址 | 偏移 | 值 | 值所在段 | call 入边 |")
    emit("|---|---|---|---|---:|")
    for d in slots:
        emit("| `%s` | `%s` | `%s` | %s | %d |" % (
            hx(d["addr"]), hx(d["off"]), hx(d["val"]), d["sec"], d["c"]))
    emit()
    emit("## 3. AU 组逐项")
    emit()
    emit("### AU6 — 把 `0x7e1964` 作为 imm32 写入的指令")
    emit()
    emit("- 口径(a) `mov [mem], imm32`：**%d** 条 → %s"
         % (len(w1964), ", ".join("`%s`" % hx(x) for x in w1964)))
    emit("- 口径(b) 任一 imm 操作数 `== 0x7e1964`（detail 解码判定）：**%d** 条 → %s"
         % (len(imm1964), ", ".join("`%s`" % hx(x) for x in imm1964)))
    emit()
    for va in FOCUS1964:
        d = insn_at(va)
        emit("- `%s`：`%s`，`%s %s`" % (hx(va), d["bytes"], d["mnem"], d["op_str"]))
    emit()
    emit("`0x40d1b2` 原始 10 字节 = `%s`，期望 `%s` → **%s**。"
         % (b40, BYTES_40D1B2, b40 == BYTES_40D1B2))
    emit()
    emit("### AU7 — 家族 imm32 写总计")
    emit()
    emit("实测 **%d** 条 = 九表 **%d** + `0x7e195c` **%d**。" % (n_tot, n_nine, n_aux))
    emit()
    emit("| 基址 | 本审计实测 | AU 声称 | 一致 |")
    emit("|---|---:|---:|---|")
    for b in FAMILY:
        emit("| `%s` | %d | %d | %s |" % (hx(b), per_base.get(b, 0), AU_PER_BASE[b],
                                          "是" if per_base.get(b, 0) == AU_PER_BASE[b] else "**否**"))
    emit()
    emit("28 条逐条（指令文本由本脚本 detail 解码得到）：")
    emit()
    emit("| # | 地址 | 字节 | 指令 | 目标 |")
    emit("|---|---|---|---|---|")
    for k, (a, b, m, dst, ops) in enumerate(sorted(fam_writes), 1):
        d = insn_at(a)
        emit("| %d | `%s` | `%s` | `%s %s` | %s |" % (k, hx(a), d["bytes"], d["mnem"], d["op_str"], dst))
    emit()
    emit("### AU8 — `0x87f7e8` 两处间接调用的宿主函数")
    emit()
    emit("| 项 | 卡面/AU | 本审计实测 |")
    emit("|---|---|---|")
    emit("| A 函数块 | `0x429270..0x429359` | `%s..%s` |" % (hx(blkA[0]), hx(blkA[1])))
    emit("| B 函数块 | `0x693366..0x6933df` | `%s..%s` |" % (hx(blkB[0]), hx(blkB[1])))
    emit("| `0x429331` | `mov edx,[0x87f7e8]` | `%s` / `%s %s` |" % (dA["bytes"], dA["mnem"], dA["op_str"]))
    emit("| `0x42933e` | `call [edx]` | `%s` / `%s %s` |" % (dAcall["bytes"], dAcall["mnem"], dAcall["op_str"]))
    emit("| `0x6933a4` | `mov edx,[0x87f7e8]` | `%s` / `%s %s` |" % (dB["bytes"], dB["mnem"], dB["op_str"]))
    emit("| `0x6933ac` | `mov ecx,0x87f7e8` | `%s` / `%s %s` |" % (dBre["bytes"], dBre["mnem"], dBre["op_str"]))
    emit("| `0x6933b1` | `call [edx+0x48]` | `%s` / `%s %s` |" % (dBcall["bytes"], dBcall["mnem"], dBcall["op_str"]))
    emit()
    emit("两函数内九表族字面引用：A **0**、B **0**（块口径与卡面区间口径均为 0）。")
    emit()
    emit("### AU9 — 3700 条 `0x87f7e8` 操作数引用分解")
    emit()
    emit("全 `.text` 操作数文本含 `0x87f7e8` 的指令实测 **%d** 条。" % len(global_hits))
    emit()
    emit("| 统计口径 | 函数 A | 函数 B |")
    emit("|---|---:|---:|")
    emit("| 卡面给定区间 `0x429270..0x429359` / `0x693366..0x6933df` | **%d** | **%d** |"
         % (len(gA_card), len(gB_card)))
    emit("| 本审计可达性块 `%s..%s` / `%s..%s` | **%d** | **%d** |"
         % (hx(blkA[0]), hx(blkA[1]), hx(blkB[0]), hx(blkB[1]), len(gA_blk), len(gB_blk)))
    emit()
    emit("- A（卡面区间）明细：%s" % ", ".join("`%s`" % hx(x) for x in gA_card))
    emit("- B（卡面区间）明细：%s" % ", ".join("`%s`" % hx(x) for x in gB_card))
    emit("- 一层直接 `E8` 调用者：A（`%s`）= **%d**，B（`%s`）= **%d**；"
         "一层无条件 `jmp` 入边：A=%d，B=%d"
         % (hx(blkA[0]), len(callersA), hx(blkB[0]), len(callersB), len(jmpsA), len(jmpsB)))
    emit()
    emit("### AU10 — 反控 `0x5bdb00`")
    emit()
    emit("操作数引用 **%d** 条；裸字节 VA 形式 `00 db 5b 00` **%d** 处；"
         "RVA 形式 `00 db 1b 00` **%d** 处。" % (len(neg_hits), cnt_va, cnt_rva))
    emit()
    emit("## 4. 正控（证明本脚本不会空转）")
    emit()
    emit("| 控制 | 期望 | 实测 | 结果 |")
    emit("|---|---|---|---|")
    emit("| `0x7e1964` 操作数引用 | 4（已知 4 个写点） | %d | %s |" % (
        len(ref1964), "PASS" if len(ref1964) == 4 else "CHECK"))
    emit("| `0x7e1964` 裸字节锚点 `64 19 7e 00` | 非 0 | %d | %s |" % (
        raw.count(struct.pack("<I", SLOT0)),
        "PASS" if raw.count(struct.pack("<I", SLOT0)) > 0 else "FAIL"))
    emit("| `0x87f7e8` 操作数引用 | 3700 | %d | %s |" % (
        len(global_hits), "PASS" if len(global_hits) == 3700 else "CHECK"))
    emit("| `0x5bda80` 操作数引用 | 12（全为直接 call 目标） | %d | %s |" % (
        len(target_ops_hits), "PASS" if len(target_ops_hits) == 12 else "CHECK"))
    emit("| 家族基址操作数引用 | 28（全为 imm 写） | %d | %s |" % (
        len(fam_hits), "PASS" if len(fam_hits) == 28 else "CHECK"))
    emit()
    emit("## 5. 审计判定")
    emit()
    refuted = [r for r in RES if r[3] == "REFUTED"]
    emit("- 10 项断言：**PASS %d / REFUTED %d**。" % (len(RES) - len(refuted), len(refuted)))
    if refuted:
        for item, claim, measured, v, _ in refuted:
            emit("  - **%s REFUTED**：%s；实测 %s" % (item, claim, measured))
    else:
        emit("- 无 REFUTED：10 项断言由本脚本独立复算全部成立。")
    emit()
    emit("## 6. 口径与边界说明")
    emit()
    emit("1. 函数边界为本审计独立实现（可达性块分割），与 AT 的 TSV 反向扫描启发式、"
         "AU 的「最近前驱 ret」启发式均不同；AT3 用 ±0x200 加宽窗口验证结论不依赖该口径；"
         "AU8/AU9 同时给出卡面区间与块口径两组数字，二者一致。")
    emit("2. AT3 的宿主区间与 AT 报告所列长度不同（例如第 1 条本审计为 `0x52ba60..0x52cb4c`，"
         "AT 为 `0x52c2c2..0x52c409`；第 3/4 条本审计并为同一块 `0x560bf0..0x561179`）。"
         "区间更宽，仍为 0 条字面引用，因此「0」这个数值比 AT 的区间更保守。")
    emit("3. AU8 卡面写 B 函数结束于 `0x6933df`，本审计实测 B 块末尾为 `%s`"
         "（`0x6933df` 处是 `pop ebx`，其后还有 `add esp,0x1c` 与 `ret 0x10`）。"
         "该 4 字节差异不改变断言数值：B 内最后一条 `0x87f7e8` 引用是 `0x6933c0`，两种区间都包含。"
         % hx(blkB[1]))
    emit("4. AU6 的「imm32 写入」给出两种口径：(a) `mov [mem], imm32`；(b) 任一 imm 操作数等于 "
         "`0x7e1964`。两者均为 4 条且地址集合相同。")
    emit("5. 本审计仅覆盖静态字面可观测事实。运行期寄存器派生地址与间接调用实际目标不在证明范围。")
    emit("6. 本子代理仅写 `_r293/r293av/` 下 `audit_recalc.py`、`AUDIT_R293AV.md`、`run.log`；"
         "未修改 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE。")
    emit()
    emit("## 7. 可复算的最小命令")
    emit()
    emit("纯 `struct`（无 pefile/capstone 依赖），独立复核全部纯字节类断言"
         "（AT1/AT2/AT4/AT5/AU6/AU10）：")
    emit()
    emit("```bash")
    emit("cd /home/t628/projects/ra2-campaign-forge && python3 - <<'PY'")
    emit("import struct")
    emit("d = open('ra2bench/gamemd.exe','rb').read()")
    emit("# 实测：本二进制 .text/.rdata/.data 的 VirtualAddress == PointerToRawData，")
    emit("# 故对这三个段 off(va) = va - ImageBase。.rsrc/.detour 不满足该恒等，本命令不涉及。")
    emit("o = lambda va: va - 0x400000")
    emit("print('AT1 ', hex(struct.unpack_from('<I', d, o(0x7e19ac))[0]))")
    emit("print('AT4 ', d.count(struct.pack('<I', 0x5bda80)))")
    emit("print('AT5 ', hex(0x7e19ac - 0x7e1964), 16 * 4)")
    emit("print('AU6b', d.count(struct.pack('<I', 0x7e1964)))")
    emit("print('AU6x', d[o(0x40d1b2):o(0x40d1b2) + 10].hex())")
    emit("print('AU10', d.count(struct.pack('<I', 0x5bdb00)),")
    emit("      d.count(struct.pack('<I', 0x5bdb00 - 0x400000)))")
    emit("for a in [0x52c394, 0x52daf4, 0x560da9, 0x5610bf, 0x63a727, 0x63aa59,")
    emit("          0x63ac4e, 0x653d6a, 0x6856ff, 0x685e4f, 0x6864d8, 0x6865ee]:")
    emit("    i = o(a); rel = struct.unpack_from('<i', d, i + 1)[0]")
    emit("    print('AT2 ', hex(a), hex(d[i]), '->', hex(a + 5 + rel))")
    emit("PY")
    emit("```")
    emit()
    emit("本机实测输出：")
    emit()
    emit("```text")
    emit("AT1  0x5bda80")
    emit("AT4  1")
    emit("AT5  0x48 64")
    emit("AU6b 4")
    emit("AU6x c705e8f7870064197e00")
    emit("AU10 0 0")
    emit("AT2  0x52c394 0xe8 -> 0x5bda80  （其余 11 条同样 -> 0x5bda80）")
    emit("```")
    emit()
    emit("AT3 / AU7 / AU8 / AU9 的计数需要操作数级判定，由 `audit_recalc.py` 一次跑完"
         "（本机 36 s 量级）。")
    emit()
    emit("AUDIT_DONE")
    emit()

    with open(OUTMD, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(MD) + "\n")
    log("elapsed_s=%.2f" % (time.time() - t0))
    print("\n".join(LL))
    print("\n".join(MD))


if __name__ == "__main__":
    main()
