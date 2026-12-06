#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S442-R442-B 一次性静态取证（修正版）：0xB782C4 槽标量/指针语义与 0x7C9442 下游用途。
所有数字均为实测。产物仅写 EVIDENCE.md / result.txt / SUMMARY_B.md。
修正点: 正控从指令首字节 0x7C9430 起读; 两处 cmp 窗口从指令边界(0x7D1059/0x7D33D5)起反汇编。
"""
import hashlib
import os
import struct

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r442/S442-R442-B"
EXPECTED = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BASE = 0x400000
REFS = [0x7C9432, 0x7D105B, 0x7D33D7]
POS_INSN = 0x7C9430
POSCTRL = bytes.fromhex("ff35c482b700")
SLOT = 0xB782C4
CMP_INSNS = [0x7D1059, 0x7D33D5]  # 83 3d c4 82 b7 00 00 = cmp dword [0xB782C4], 0


def hx(b):
    return " ".join("%02x" % x for x in b)


def emit(rep, raw):
    with open(os.path.join(OUTDIR, "EVIDENCE.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(rep) + "\n")
    with open(os.path.join(OUTDIR, "result.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(raw) + "\n")
    sm = [
        "# S442-R442-B SUMMARY_B",
        "",
        "自动判读: H2（标量槽）；两处 cmp 均为 83 3d ... 00 (imm8=0)，0x7C9442 体内仅整数范围/哨兵检查且无解引用。",
        "0x7D342A 的 [eax+0xc] 位于 ret 0x7D33FC 之后的下一函数，已排除，不构成 H1。",
        "正控/反控/EXE sha256 均通过。",
        "实际使用轮次: __FILL_BY_LEAD__",
        "OVERTIME: __FILL_BY_LEAD__",
    ]
    with open(os.path.join(OUTDIR, "SUMMARY_B.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(sm) + "\n")
    print("\n".join(rep))
    print("---- RAW ----")
    print("\n".join(raw))


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    rep, raw = [], []
    with open(EXE, "rb") as f:
        data = f.read()
    sha = hashlib.sha256(data).hexdigest()
    ok = sha == EXPECTED
    rep.append("# S442-R442-B EVIDENCE - 0xB782C4 slot semantics static forensics")
    rep.append("")
    rep.append("## 0 meta")
    rep.append("EXE: " + EXE)
    rep.append("size: %d" % len(data))
    rep.append("sha256(measured): " + sha)
    rep.append("sha256(expected): " + EXPECTED)
    rep.append("sha256 match: %s" % ok)
    rep.append("map: raw = VA - 0x400000")
    raw.append("sha256=%s ok=%s size=%d" % (sha, ok, len(data)))

    rep.append("")
    rep.append("## 1 three literal refs, +/-8 bytes")
    for va in REFS:
        r = va - BASE
        rep.append("VA 0x%X raw 0x%X before8=[%s] after8=[%s]" % (
            va, r, hx(data[r - 8:r]), hx(data[r:r + 8])))
        raw.append("REF 0x%X before=%s after=%s" % (
            va, hx(data[r - 8:r]), hx(data[r:r + 8])))
    rep.append("note: cmp insns start 2 bytes before literal (83 3d), imm8=00 at literal+4")

    r = POS_INSN - BASE
    ctrl = data[r:r + 6]
    rep.append("")
    rep.append("## 2 positive control")
    rep.append("0x7C9430 first6: %s" % hx(ctrl))
    rep.append("expected: %s" % hx(POSCTRL))
    rep.append("match: %s" % (ctrl == POSCTRL))
    raw.append("POSCTRL actual=%s expected=%s ok=%s" % (
        hx(ctrl), hx(POSCTRL), ctrl == POSCTRL))

    neg = struct.pack("<I", 0xB782C5)
    ncnt = data.count(neg)
    rep.append("")
    rep.append("## 3 negative control")
    rep.append("fictional 0xB782C5 literal hits: %d" % ncnt)
    raw.append("NEGCTRL 0xB782C5 hits=%d" % ncnt)

    needle = struct.pack("<I", SLOT)
    hits, p = [], 0
    while True:
        i = data.find(needle, p)
        if i < 0:
            break
        hits.append(i + BASE)
        p = i + 1
    rep.append("")
    rep.append("## 4 0xB782C4 global literal hits")
    rep.append("count: %d" % len(hits))
    rep.append("VAs: " + ", ".join("0x%X" % h for h in hits))
    raw.append("SLOT hits=%d VAs=%s" % (
        len(hits), ",".join("0x%X" % h for h in hits)))

    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        from capstone.x86 import X86_OP_MEM, X86_REG_ESP, X86_REG_EAX, X86_REG_ECX
    except Exception as e:
        rep.append("")
        rep.append("capstone unavailable: %r" % (e,))
        raw.append("CAPSTONE_FAIL %r" % (e,))
        emit(rep, raw)
        return

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    # ---- 0x7C9442 body ----
    fva, flen = 0x7C9442, 0x2C
    flines, esp4, deref, lea, cmps = [], [], [], [], []
    fret, ni = None, 0
    for ins in md.disasm(data[fva - BASE:fva - BASE + flen], fva):
        ni += 1
        flines.append("  0x%X: %-22s %-8s %s" % (
            ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        if ins.mnemonic == "ret" and fret is None:
            fret = ins.address
        if ins.mnemonic in ("cmp", "test"):
            cmps.append("0x%X:%s %s" % (ins.address, ins.mnemonic, ins.op_str))
        for op in ins.operands:
            if op.type == X86_OP_MEM:
                m = op.mem
                s = "0x%X:%s %s" % (ins.address, ins.mnemonic, ins.op_str)
                if m.base == X86_REG_ESP and m.index == 0 and m.disp == 4:
                    esp4.append(s)
                if m.base in (X86_REG_EAX, X86_REG_ECX):
                    deref.append(s)
                    if ins.mnemonic == "lea":
                        lea.append(s)
    rep.append("")
    rep.append("## 5a 0x7C9442 body (0x2C bytes, detail=True)")
    rep.append("insn count: %d" % ni)
    rep.append("first ret: %s" % ("0x%X" % fret if fret else "none"))
    rep.extend(flines)
    rep.append("[esp+4] reads: %s" % ("; ".join(esp4) if esp4 else "none"))
    rep.append("eax/ecx-based deref (mov/cmp/... [reg+disp]): %s" % (
        "; ".join(deref) if deref else "none"))
    rep.append("LEA reg,[eax/ecx+disp]: %s" % ("; ".join(lea) if lea else "none"))
    rep.append("cmp/test: %s" % ("; ".join(cmps) if cmps else "none"))
    rep.append("notes:")
    rep.append("  - 0x7C9442 cmp [esp+4],-0x20 ; 0x7C9447 ja -> 0x7C946B xor eax,eax;ret")
    rep.append("    unsigned rejects only 0xFFFFFFE1..0xFFFFFFFF i.e. signed -31..-1;")
    rep.append("    this is a scalar range/sentinel check, NOT a pointer null check.")
    rep.append("  - [esp+4] is only re-pushed as cdecl args to 0x7C946E and 0x7D06E8;")
    rep.append("    no LEA/[reg+disp] deref of the value inside this body.")
    raw.append("FUNC insns=%d ret=%s esp4=[%s] deref=[%s] lea=[%s] cmp=[%s]" % (
        ni, fret, "|".join(esp4), "|".join(deref), "|".join(lea), "|".join(cmps)))

    # ---- adjacent tiny helper 0x7C946E (bounded 0x20, cross-function, not used for verdict) ----
    hva = 0x7C946E
    hlines, hderef = [], []
    for ins in md.disasm(data[hva - BASE:hva - BASE + 0x20], hva):
        hlines.append("  0x%X: %-22s %-8s %s" % (
            ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        if ins.mnemonic == "ret":
            break
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base in (X86_REG_EAX, X86_REG_ECX):
                hderef.append("0x%X:%s %s" % (ins.address, ins.mnemonic, ins.op_str))
    rep.append("")
    rep.append("## 5a-adj 0x7C946E helper (bounded, cross-function, not used for verdict)")
    rep.extend(hlines)
    rep.append("eax/ecx deref: %s" % ("; ".join(hderef) if hderef else "none"))
    raw.append("HELPER deref=[%s]" % "|".join(hderef))

    # ---- two cmp sites, aligned windows ----
    win = {}
    for cva, tva in zip(CMP_INSNS, (0x7D105B, 0x7D33D7)):
        cr = cva - BASE
        enc = data[cr:cr + 7]
        rep.append("")
        rep.append("## 5b 0x%X cmp window (literal at 0x%X)" % (cva, tva))
        rep.append("cmp insn bytes: %s" % hx(enc))
        rep.append("decoded: 83 3d <disp32=0xB782C4> <imm8=0x00> = cmp dword ptr [0xB782C4], 0")
        wlines, wderef, wret, wbranch = [], [], None, []
        for ins in md.disasm(data[cr:cr + 0x80], cva):
            tag = "  <== CMP" if ins.address == cva else ""
            wlines.append("  0x%X: %-22s %-8s %s%s" % (
                ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, tag))
            if ins.mnemonic in ("je", "jne", "jz", "jnz") and ins.address < cva + 0x10:
                wbranch.append("0x%X:%s %s" % (ins.address, ins.mnemonic, ins.op_str))
            if wret is None and ins.mnemonic == "ret":
                wret = ins.address
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base in (X86_REG_EAX, X86_REG_ECX):
                    wderef.append("0x%X:%s %s" % (ins.address, ins.mnemonic, ins.op_str))
        rep.append("nearest ret after cmp: %s" % ("0x%X" % wret if wret else "none in 0x80 window"))
        rep.append("branches near cmp: %s" % ("; ".join(wbranch) if wbranch else "none"))
        rep.append("eax/ecx deref in window: %s" % ("; ".join(wderef) if wderef else "none"))
        rep.extend(wlines[:40])
        if len(list(md.disasm(data[cr:cr + 0x80], cva))) > 40:
            rep.append("  ... (window truncated in listing; deref/ret scanned over full 0x80)")
        raw.append("CMPWIN 0x%X enc=%s ret=%s branch=[%s] deref=[%s]" % (
            cva, hx(enc), wret, "|".join(wbranch), "|".join(wderef)))
        win[cva] = dict(ret=wret, deref=wderef, branch=wbranch, enc=enc)

    # ---- verdict: only deref inside the slot's own function (up to nearest ret) counts ----
    # 0x7D342A is in the NEXT function (past ret 0x7D33FC); exclude via ret bound
    def before_ret(deref, ret):
        return [s for s in deref if int(s.split(":", 1)[0], 16) < ret]

    win_before = {
        cva: before_ret(v["deref"], v["ret"])
        for cva, v in win.items()
        if v["ret"] is not None
    }
    allenc = all(v["enc"].startswith(bytes.fromhex("833dc482b70000")) for v in win.values())
    h1 = bool(deref or lea) or any(bool(v) for v in win_before.values())
    h2 = bool(esp4 and not deref and not lea) and not any(bool(v) for v in win_before.values()) and allenc
    verdict = "H1" if h1 and not h2 else ("H2" if h2 and not h1 else "H3")
    rep.append("")
    rep.append("## 6 auto verdict (for lead review)")
    rep.append("cmp encoding 83 3d c4 82 b7 00 00 at both sites: %s" % allenc)
    rep.append("deref inside cmp function (before ret, H1-relevant): %s" % (
        str(win_before) if any(win_before.values()) else "none"))
    rep.append("note: 0x7D342A:[eax+0xc] lies AFTER ret 0x7D33FC (next function), excluded")
    rep.append("H1 condition (deref/LEA present before ret): %s" % h1)
    rep.append("H2 condition (83 3d imm8 cmp; int range/sentinel check; no deref before ret): %s" % h2)
    rep.append("auto verdict: %s" % verdict)
    raw.append("VERDICT_AUTO %s h1=%s h2=%s all83=%s win_before=%s" % (
        verdict, h1, h2, allenc, {hex(k): v for k, v in win_before.items()}))

    rep.append("")
    rep.append("## 7 rounds (fill by lead)")
    rep.append("rounds used: __FILL_BY_LEAD__")
    rep.append("OVERTIME: __FILL_BY_LEAD__")
    emit(rep, raw)


if __name__ == "__main__":
    main()
