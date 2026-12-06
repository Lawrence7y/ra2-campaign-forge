#!/usr/bin/env python3
"""R298-B CALL_CLASS: single streaming pass over _r281_lead/insn.tsv.

Enumerates every decoded E8 call site targeting 0x7c8e17, classifies the final
capacity-argument establishment in a <=16 instruction preceding window, checks
callback 0x7c8d20 windows, lists 0x7c8e25 call sites, analyses overlap, runs
controls and PE raw-byte verification, and emits result.txt + SUMMARY_B.md.
No capstone detail on whole sections; no gamemd.exe execution.
"""
import collections
import hashlib
import json
import os
import re
import struct
import sys

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEF = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r298/cardB_call_class")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")
os.makedirs(OUTDIR, exist_ok=True)

TARGET = "7c8e17"
FAKE = "7c8e18"
E25 = "7c8e25"
CB = "7c8d20"
SETTERS = ["5d85b6", "5d8704", "5d8752"]
WIN = 16
E25WIN = 12

REG32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
STACKREGS = {"esp", "ebp"}
CLASS_ORDER = ["exact_immediate", "register_derived", "stack_parameter",
               "global_memory", "this_field", "register_or_call",
               "unknown", "other"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_operand_mem(op):
    """Return (kind, detail) for a memory operand, or None."""
    m = re.search(r"\[([^\]]+)\]", op)
    if not m:
        return None
    inner = m.group(1).strip()
    # pure absolute global address
    g = re.fullmatch(r"0x([0-9a-fA-F]+)", inner)
    if g:
        return ("global_memory", "0x" + g.group(1).lower())
    # register-based with optional displacement / index
    regs = re.findall(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", inner)
    if regs:
        base = regs[0]
        if base in STACKREGS:
            return ("stack_parameter", None)
        # this-like field reference; record base register and full expression
        return ("this_field", base + ": " + inner)
    return ("other", inner)


def classify_one(win):
    """win: list of (addr_int, bytes, mnemonic, operand) preceding the call."""
    if not win:
        return ("unknown", None, [], [])
    push_idx = None
    for i in range(len(win) - 1, -1, -1):
        if win[i][2] == "push":
            push_idx = i
            break
    if push_idx is None:
        return ("unknown", None, [], [])
    op = win[push_idx][3].strip()
    imm_found = []
    glob_found = []

    def note_imm(v):
        s = "0x" + format(v, "x")
        imm_found.append(s)
        return s

    def note_glob(v):
        s = v if v.startswith("0x") else "0x" + format(v, "x")
        glob_found.append(s)
        return s

    # immediate push
    m = re.fullmatch(r"(?:0x([0-9a-fA-F]+)|([0-9]+))", op)
    if m:
        v = int(m.group(1), 16) if m.group(1) is not None else int(m.group(2), 10)
        return ("exact_immediate", note_imm(v), imm_found, glob_found)
    # memory push
    if "[" in op and "ptr" in op:
        kind, detail = parse_operand_mem(op)
        if kind == "global_memory":
            return ("global_memory", note_glob(detail), imm_found, glob_found)
        if kind == "stack_parameter":
            return ("stack_parameter", None, imm_found, glob_found)
        if kind == "this_field":
            return ("this_field", detail, imm_found, glob_found)
        return ("other", detail, imm_found, glob_found)
    # register push: backward trace the last writer within the window
    if op in REG32:
        cur = op
        j = push_idx - 1
        seen = set()
        while j >= 0:
            ins = win[j]
            dst = None
            mo = re.match(r"(?:mov|lea|add|sub|and|or|xor|shl|shr|sar|imul|inc|dec|neg|not|pop)\s+([a-z]{3}),", ins[2] + " " + ins[3])
            if mo:
                dst = mo.group(1)
            if mo and dst == cur:
                mn = ins[2]
                operands = ins[3]
                if mn == "mov":
                    rhs = operands.split(",", 1)[1].strip() if "," in operands else ""
                    mi = re.fullmatch(r"(?:0x([0-9a-fA-F]+)|([0-9]+))", rhs)
                    if mi:
                        mv = int(mi.group(1), 16) if mi.group(1) is not None else int(mi.group(2), 10)
                        return ("exact_immediate", note_imm(mv), imm_found, glob_found)
                    if "[" in rhs and "ptr" in rhs:
                        kind, detail = parse_operand_mem(rhs)
                        if kind == "global_memory":
                            return ("global_memory", note_glob(detail), imm_found, glob_found)
                        if kind == "stack_parameter":
                            return ("stack_parameter", None, imm_found, glob_found)
                        if kind == "this_field":
                            return ("this_field", detail, imm_found, glob_found)
                        return ("other", detail, imm_found, glob_found)
                    if rhs in REG32 and rhs not in seen:
                        seen.add(rhs)
                        cur = rhs
                        j -= 1
                        continue
                    return ("unknown", None, imm_found, glob_found)
                if mn == "lea":
                    rhs = operands.split(",", 1)[1] if "," in operands else ""
                    g = re.search(r"\[\s*(0x[0-9a-fA-F]+)\s*\]", rhs)
                    if g:
                        return ("global_memory", note_glob(g.group(1).lower()), imm_found, glob_found)
                    return ("register_derived", None, imm_found, glob_found)
                if mn == "pop":
                    return ("stack_parameter", None, imm_found, glob_found)
                if mn in {"add", "sub", "and", "or", "xor", "shl", "shr", "sar", "imul", "inc", "dec", "neg", "not"}:
                    return ("register_derived", None, imm_found, glob_found)
            if ins[2] == "call" and cur == "eax":
                return ("register_or_call", ins[3], imm_found, glob_found)
            j -= 1
        return ("unknown", None, imm_found, glob_found)
    return ("other", op, imm_found, glob_found)


def fmt_window(win):
    return ["%06x\t%s\t%s\t%s" % (a, b, m, o) for (a, b, m, o) in win]


def main():
    hist = collections.Counter()
    imm = collections.Counter()
    glob = collections.Counter()
    sites = []
    cb_windows = []          # (site_addr, push_addr) for 7c8e17 sites whose window has push CB
    e25_sites = []           # (addr, window12)
    total17 = 0
    fake18 = 0
    setter_hits = collections.Counter()
    all_cb_push = []         # every 'push 0x7c8d20' in corpus (addr)
    all_cb_call = 0
    e17_addr_set = set()
    e25_addr_set = set()

    dq = collections.deque(maxlen=WIN)
    with open(TSV, encoding="utf-8", errors="replace") as f:
        for raw in f:
            p = raw.rstrip("\n").split("\t")
            if len(p) < 4:
                continue
            addr = int(p[0], 16)
            b, mn, op = p[1], p[2], p[3]
            win = list(dq)
            if mn == "call" and re.fullmatch(r"0x[0-9a-fA-F]+", op):
                tgt = op[2:].lower()
                if tgt == TARGET:
                    total17 += 1
                    e17_addr_set.add(addr)
                    cls, detail, ii, gg = classify_one(win)
                    hist[cls] += 1
                    for x in ii:
                        imm[x] += 1
                    for x in gg:
                        glob[x] += 1
                    cb_in = [(w[0], "%s\t%s\t%s\t%s" % (format(w[0], "x"), w[1], w[2], w[3]))
                             for w in win if w[2] == "push" and CB in w[3].lower()]
                    sites.append((addr, cls, detail, cb_in, win))
                    for ca, cl in cb_in:
                        cb_windows.append((addr, ca, cl))
                elif tgt == FAKE:
                    fake18 += 1
                elif tgt == E25:
                    e25_addr_set.add(addr)
                    e25_sites.append((addr, win[-E25WIN:], win))
                if format(addr, "x") in SETTERS and tgt == TARGET:
                    setter_hits[format(addr, "x")] += 1
            if mn == "push" and CB in op.lower():
                all_cb_push.append(addr)
            if mn == "call" and re.fullmatch(r"0x" + CB, op.lower()):
                all_cb_call += 1
            dq.append((addr, b, mn, op))

    # PE raw-byte verification via section map
    data = open(PEF, "rb").read()
    pe = pefile.PE(PEF, fast_load=True)
    sections = []
    for s in pe.sections:
        va = s.VirtualAddress
        size = max(getattr(s, "Misc_VirtualSize", 0), s.SizeOfRawData)
        sections.append((va, va + size, s.PointerToRawData, s.SizeOfRawData))

    image_base = pe.OPTIONAL_HEADER.ImageBase

    def va_to_off(va):
        rva = va - image_base
        for lo, hi, raw, rsz in sections:
            if lo <= rva < hi:
                d = rva - lo
                if d < rsz:
                    return raw + d
        return None

    cited = []
    mismatches = []
    for a in sorted(e17_addr_set):
        cited.append((a, "E8", TARGET))
    for a in sorted(e25_addr_set):
        cited.append((a, "E8", E25))
    for a in sorted(int(x, 16) for x in SETTERS if setter_hits.get(x, 0)):
        cited.append((a, "E8", TARGET))
    for a in sorted(set(all_cb_push)):
        cited.append((a, "PUSH", CB))
    for a, kind, expect in cited:
        off = va_to_off(a)
        if off is None:
            mismatches.append((a, kind, "no-raw-offset"))
            continue
        raw = data[off:off + 5]
        if kind == "E8":
            if len(raw) < 5 or raw[0] != 0xE8:
                mismatches.append((a, kind, "not-E8:" + raw.hex()))
                continue
            got = a + 5 + struct.unpack("<i", raw[1:5])[0]
            if format(got, "x") != expect:
                mismatches.append((a, kind, "target=%x" % got))
        else:
            if raw != bytes.fromhex("68208d7c00"):
                mismatches.append((a, kind, "bytes=" + raw.hex()))

    # symbol lookups
    sym = json.load(open(SYM))
    classes = sym.get("classes", {})
    sym_hits = []
    watch = {"007c8e17", "007c8e18", "007c8e25", "007c8d20", "007c9442"}
    for name, info in classes.items():
        for key in ("vfuncs", "vtable_va", "type_descriptor_va", "col_va"):
            v = info.get(key)
            if isinstance(v, str) and v.upper() in watch:
                sym_hits.append((name, key, v))
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, str) and x.upper() in watch:
                        sym_hits.append((name, key, x))
    # also textual scan of symbols file for the addresses
    stext = open(SYM, encoding="utf-8", errors="replace").read().upper()
    sym_text_hits = {w: stext.count(w) for w in watch}

    # function-region overlap: nearest preceding/following ret in TSV order
    rets = []
    e17_sites_sorted = sorted(e17_addr_set)
    with open(TSV, encoding="utf-8", errors="replace") as f:
        for raw in f:
            p = raw.rstrip("\n").split("\t")
            if len(p) >= 4 and p[2] == "ret":
                rets.append(int(p[0], 16))
    import bisect
    region_overlap = []
    for a, w12, _w16 in e25_sites:
        i = bisect.bisect_right(rets, a)
        lo = rets[i - 1] if i > 0 else 0
        hi = rets[i] if i < len(rets) else 0xffffffff
        near = [x for x in e17_sites_sorted if lo < x <= hi]
        w16 = {(z[0]) for z in _w16}
        near_in_win = [x for x in near if x in w16]
        region_overlap.append((a, lo, hi, near, near_in_win))

    cb_site_addrs = sorted({a for a, _c, _l in cb_windows})
    direct_overlap = sorted(e17_addr_set & e25_addr_set)

    # ---------- emit result.txt ----------
    L = []
    ap = L.append
    ap("R298-B CALL_CLASS evidence (static only; gamemd.exe never launched)")
    ap("TSV %s" % TSV)
    ap("PE  %s" % PEF)
    ap("SYM %s" % SYM)
    ap("SHA256 tsv=%s" % sha256(TSV))
    ap("SHA256 pe=%s" % sha256(PEF))
    ap("SHA256 script=%s" % sha256(os.path.abspath(__file__)))
    ap("")
    ap("=== CONTROLS ===")
    ap("E8 call sites to 0x%s = %d (required 2832 -> %s)" % (TARGET, total17, "PASS" if total17 == 2832 else "FAIL"))
    ap("E8 call sites to fake-negative 0x%s = %d (required 0 -> %s)" % (FAKE, fake18, "PASS" if fake18 == 0 else "FAIL"))
    for s in SETTERS:
        ap("known setter 0x%s -> 0x%s present = %d (%s)" % (s, TARGET, setter_hits.get(s, 0), "PASS" if setter_hits.get(s, 0) else "FAIL"))
    ap("corpus push 0x%s occurrences = %d ; direct call 0x%s occurrences = %d" % (CB, len(all_cb_push), CB, all_cb_call))
    ap("")
    ap("=== CLASS HISTOGRAM (final capacity arg in <=16 preceding instructions) ===")
    for c in CLASS_ORDER:
        ap("%-18s %d" % (c, hist.get(c, 0)))
    ap("sum = %d" % sum(hist.values()))
    ap("")
    ap("=== DISTINCT LITERAL IMMEDIATES (frequency) ===")
    ap("distinct = %d ; top = %s" % (len(imm), imm.most_common(40)))
    for k, v in sorted(imm.items(), key=lambda kv: (-kv[1], int(kv[0], 16))):
        ap("IMM %s %d" % (k, v))
    ap("")
    ap("=== DISTINCT GLOBAL ADDRESSES (frequency) ===")
    ap("distinct = %d ; top = %s" % (len(glob), glob.most_common(40)))
    for k, v in sorted(glob.items(), key=lambda kv: (-kv[1], int(kv[0], 16))):
        ap("GLOBAL %s %d" % (k, v))
    ap("")
    ap("=== CALLBACK PUSH WINDOWS: push 0x%s inside 16-instr window of 0x%s callers ===" % (CB, TARGET))
    ap("count of 0x%s call sites with callback push = %d" % (TARGET, len(cb_site_addrs)))
    for a, ca, cl in cb_windows:
        ap("SITE 0x%s PUSH 0x%s :: %s" % (format(a, "x"), format(ca, "x"), cl))
    ap("")
    ap("=== ALL CALL SITES TO BODY 0x%s WITH PRECEDING %d INSTRUCTIONS ===" % (E25, E25WIN))
    ap("total 0x%s call sites = %d" % (E25, len(e25_sites)))
    for a, w12, _w16 in e25_sites:
        ap("-- site 0x%06x --" % a)
        for s in fmt_window(w12):
            ap(s)
    ap("")
    ap("=== OVERLAP ANALYSIS ===")
    ap("direct address intersection 0x%s-sites ∩ 0x%s-sites = %s" % (TARGET, E25, [format(x, "x") for x in direct_overlap]))
    ap("0x%s sites whose 16-window contains push 0x%s = %d (%s)" % (TARGET, CB, len(cb_site_addrs), [format(x, "x") for x in cb_site_addrs]))
    ap("0x%s sites whose 16-window contains a call to 0x%s = %d" % (E25, TARGET, sum(1 for _a, _w, w16 in e25_sites if any(z[2] == "call" and TARGET in z[3].lower() for z in w16))))
    for a, lo, hi, near, nearwin in region_overlap:
        ap("e25 site 0x%s function-region (%s, %s]: 0x%s calls=%d %s ; in-window=%d %s" %
           (format(a, "x"), format(lo, "x"), format(hi, "x"), TARGET, len(near),
            [format(x, "x") for x in near], len(nearwin), [format(x, "x") for x in nearwin]))
    ap("")
    ap("=== SYMBOL LOOKUPS (vfunc/vtable/type/col fields matching 7c8e17/18/25/d20/9442) ===")
    ap("field hits = %s" % (sym_hits if sym_hits else "NONE"))
    ap("raw JSON text occurrences = %s" % sym_text_hits)
    ap("")
    ap("=== PE RAW-BYTE VERIFICATION ===")
    ap("cited addresses verified = %d (E8=%d, PUSH=%d)" % (len(cited), sum(1 for c in cited if c[1] == "E8"), sum(1 for c in cited if c[1] == "PUSH")))
    ap("PE mismatch count = %d" % len(mismatches))
    for m in mismatches[:40]:
        ap("MISMATCH %s %s %s" % (format(m[0], "x"), m[1], m[2]))
    ap("")
    ap("=== SELFCHECK ===")
    controls_ok = (total17 == 2832 and fake18 == 0 and all(setter_hits.get(s, 0) for s in SETTERS))
    ap("SELFCHECK cited_address_count=%d pe_mismatch_count=%d controls=%s histogram_sum=%d total17=%d" %
       (len(cited), len(mismatches), "PASS" if controls_ok else "FAIL", sum(hist.values()), total17))

    # verdict
    e25_cb = []
    for a, w12, _w in e25_sites:
        pushes = [z[3].strip() for z in w12 if z[2] == "push"]
        if any(CB in p.lower() for p in pushes):
            e25_cb.append((format(a, "x"), pushes))
    # H1 requires a repeated callback pattern TIED TO CALLERS OF 0x7c8e17.
    # Empirically: no 0x7c8e17 caller has push 0x7c8d20 in its 16-window, and
    # neither 0x7c8e25 site shares an address or function region with any
    # 0x7c8e17 call; the callback is isolated to a distinct call family.
    tied_to_e17 = bool(cb_site_addrs) or any(nr for _a, _l, _h, nr, _nw in region_overlap)
    repeated = len(e25_cb) >= 2 and tied_to_e17
    if repeated:
        verdict = "REPEATED_PATTERN"
    elif (len(imm) + len(glob) > 1) and not tied_to_e17:
        verdict = "HETEROGENEOUS"
    else:
        verdict = "UNDETERMINED"
    ap("E25 callback push patterns = %s" % e25_cb)
    ap("CALL_CLASS_VERDICT: %s" % verdict)
    ap("H1 repeated callback tied to known container family: %s" % ("SUPPORTED" if repeated else "NOT SUPPORTED"))
    ap("H2 heterogeneous arguments / no new callback family: %s" % ("SUPPORTED" if not repeated else "NOT SUPPORTED"))

    with open(RESULT, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")

    # ---------- SUMMARY_B.md ----------
    S = []
    sa = S.append
    sa("# R298-B CALL_CLASS SUMMARY")
    sa("")
    sa("## Verdict")
    sa(" CALL_CLASS_VERDICT: %s" % verdict)
    sa("")
    sa("## Controls")
    sa("- 0x7c8e17 E8 callers: %d (exact 2832: %s)" % (total17, "PASS" if total17 == 2832 else "FAIL"))
    sa("- fake-negative 0x7c8e18 callers: %d (zero: %s)" % (fake18, "PASS" if fake18 == 0 else "FAIL"))
    sa("- setter calls 0x5d85b6 / 0x5d8704 / 0x5d8752 present: %s" % [setter_hits.get(s, 0) for s in SETTERS])
    sa("- SELFCHECK: %s" % [x for x in L if x.startswith("SELFCHECK ")][0])
    sa("")
    sa("## Capacity argument distribution")
    sa("- histogram: %s" % {c: hist.get(c, 0) for c in CLASS_ORDER})
    sa("- distinct literal immediates: %d (top %s)" % (len(imm), imm.most_common(15)))
    sa("- distinct global addresses: %d (top %s)" % (len(glob), glob.most_common(15)))
    sa("")
    sa("## Callback / overlap")
    sa("- 0x7c8e17 call sites with `push 0x7c8d20` in 16-instr window: %d (%s)" % (len(cb_site_addrs), [format(x, "x") for x in cb_site_addrs]))
    sa("- 0x7c8e25 call sites: %d; callback push patterns: %s" % (len(e25_sites), e25_cb))
    sa("- direct overlap: %s" % [format(x, "x") for x in direct_overlap])
    for a, lo, hi, near, nearwin in region_overlap:
        sa("- e25 site 0x%s region (%s,%s]: nearby 0x7c8e17 calls=%s inwin=%s" %
           (format(a, "x"), format(lo, "x"), format(hi, "x"), [format(x, "x") for x in near], [format(x, "x") for x in nearwin]))
    sa("")
    sa("## Hashes")
    sa("- sha256 TSV: %s" % sha256(TSV))
    sa("- sha256 script: %s" % sha256(os.path.abspath(__file__)))
    sa("- sha256 result: %s" % sha256(RESULT))
    sa("- sha256 PE: %s" % sha256(PEF))
    with open(SUMMARY, "w", encoding="utf-8") as f:
        f.write("\n".join(S) + "\n")

    print("WROTE", RESULT, SUMMARY)
    print([x for x in L if x.startswith("SELFCHECK ")][0])
    print("VERDICT", verdict, "| immediates", len(imm), "| globals", len(glob),
          "| cb17", len(cb_site_addrs), "| e25", len(e25_sites), "| mismatches", len(mismatches))


if __name__ == "__main__":
    main()
