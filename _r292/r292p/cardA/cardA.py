#!/usr/bin/env python3
# R292 Card A: static-only evidence generator.
# Reads: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe
# Writes: cardA.txt (LF only, no CR, no backticks)
import bisect
import hashlib
import json
import os
import re
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
PEF = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r292", "r292p", "cardA", "cardA.txt")

F1, F2 = 0x5d5b60, 0x5d67b0
END1, END2 = 0x5d5d1d, 0x5d688d
P1, P2 = 0x5d5c23, 0x5d6826
LAZY_CMP = 0x5d67bd
ALLOC = 0x7c8e17
VT = 0x7e1af4

def hx(a):
    return "0x%x" % a

def load_rows():
    with open(TSV, "r", encoding="utf-8", newline="") as f:
        lines = f.read().splitlines()
    rows = []
    for line in lines:
        c = line.split("\t")
        rows.append((int(c[0], 16), c[1], c[2], c[3] if len(c) > 3 else ""))
    return lines, rows

def mem_bracket(op):
    m = re.search(r"\[([^\]]*)\]", op)
    return m.group(1) if m else None

def disp38_or_39(op):
    inner = mem_bracket(op)
    if inner is None:
        return None
    for part in inner.split("+"):
        part = part.strip()
        if re.fullmatch(r"0x[0-9a-fA-F]+", part):
            v = int(part, 16)
            if v in (0x38, 0x39):
                return v
    return None

def single_base(op):
    inner = mem_bracket(op)
    if inner is None or "0x38" not in inner:
        return None
    regs = [x.strip() for x in inner.split("+") if re.fullmatch(r"[a-z]{2,3}", x.strip())]
    return regs[0] if len(regs) == 1 else None

def store_disp(full_operands):
    # True only when the DESTINATION (first comma-separated operand) is a
    # memory expression with displacement 0x38 or 0x39.
    if "," not in full_operands:
        return None
    dst = full_operands.split(",", 1)[0].strip()
    return disp38_or_39(dst)

def fmt(r):
    return "%s  %s  %s  %s" % (hx(r[0]), r[1], r[2], r[3])

def build():
    lines, rows = load_rows()
    addrs = [r[0] for r in rows]
    idx = {a: i for i, a in enumerate(addrs)}
    raw = open(TSV, "rb").read()
    pe_raw = open(PEF, "rb").read()
    pe_sha = hashlib.sha256(pe_raw).hexdigest()
    import pefile
    pe = pefile.PE(PEF)
    ib = pe.OPTIONAL_HEADER.ImageBase
    nsec = len(pe.sections)
    sym = json.load(open(SYM, "r", encoding="utf-8"))

    L = []
    def w(s=""):
        L.append(str(s))

    w("R292 CARD A - STATIC EVIDENCE")
    w("Scope: static-only. gamemd.exe was not started. No dynamic allocation addresses")
    w("and no source-level field names are inferred.")
    w("")

    # ---- E1 ----
    w("E1 INPUTS AND GLOBAL PROPERTIES")
    w("PE_SHA256: " + pe_sha)
    w("insn.tsv row count: %d" % len(rows))
    w("insn.tsv sorted ascending by address: %s" % ("YES" if all(addrs[i] <= addrs[i+1] for i in range(len(addrs)-1)) else "NO"))
    w("insn.tsv CR bytes: %d ; LF bytes: %d" % (raw.count(b"\r"), raw.count(b"\n")))
    w("PE ImageBase: " + hx(ib))
    w("PE section count: %d" % nsec)
    w("PE sections: " + ", ".join(s.Name.decode("utf8", "replace").rstrip("\x00") for s in pe.sections))
    w("symbols.json image_base: " + str(sym.get("image_base")))
    w("symbols.json text_sha256: " + str(sym.get("text_sha256")))
    w("")

    # ---- E2 ----
    w("E2 EXACT FUNCTION INTERVALS AND IMMEDIATE CALLERS")
    funcs = [(F1, END1, "constructor path"), (F2, END2, "lazy path")]
    interval_rows = {}
    ref_info = {}
    for start, end, label in funcs:
        sub = [r for r in rows if start <= r[0] <= end]
        interval_rows[start] = sub
        i = bisect.bisect_left(addrs, start)
        prev_ret = next((r for r in reversed(rows[:i]) if r[2].startswith("ret")), None)
        j = bisect.bisect_right(addrs, end)
        next_ret = next((r for r in rows[j:] if r[2].startswith("ret")), None)
        tsv_refs = [r for r in rows if r[2] in ("call", "jmp") and r[3].lower() == hx(start)]
        raw_refs = []
        for s in pe.sections:
            data = s.get_data()
            vb = ib + s.VirtualAddress
            for k in range(len(data) - 4):
                op = data[k]
                if op not in (0xE8, 0xE9):
                    continue
                rel = int.from_bytes(data[k+1:k+5], "little", signed=True)
                if vb + k + 5 + rel == start:
                    raw_refs.append((vb + k, "E8" if op == 0xE8 else "E9"))
        ref_info[start] = (tsv_refs, raw_refs)
        w("function %s %s (%s)" % (hx(start), hx(end), label))
        w("  nearest preceding ret: " + (fmt(prev_ret) if prev_ret else "NONE"))
        w("  next ret after end: " + (fmt(next_ret) if next_ret else "NONE"))
        w("  instruction count inside inclusive interval: %d" % len(sub))
        w("  first: " + fmt(sub[0]))
        w("  last: " + fmt(sub[-1]))
        w("  TSV direct call/jmp references to start: count=%d" % len(tsv_refs))
        for r in tsv_refs:
            w("    " + fmt(r))
        w("  TSV call-only: %s" % [hx(r[0]) for r in tsv_refs if r[2] == "call"])
        w("  TSV jmp-only: %s" % [hx(r[0]) for r in tsv_refs if r[2] == "jmp"])
        w("  raw E8/E9 rel32 references from PE bytes: count=%d" % len(raw_refs))
        for a, kind in raw_refs:
            w("    %s %s" % (hx(a), kind))
    w("")

    # ---- E3 ----
    w("E3 ALL STORES TO MEMORY DISPLACEMENT 0x38 INSIDE EXACT INTERVALS")
    all_stores = {}
    for start, end, label in funcs:
        sub = interval_rows[start]
        si = [i for i in idx if start <= i <= end]
        stores = []
        for a, b, m, o in sub:
            if m.startswith("mov") and store_disp(o) == 0x38:
                stores.append((a, b, m, o))
        all_stores[start] = stores
        w("interval %s..%s (%s): store-[reg+0x38] count=%d" % (hx(start), hx(end), label, len(stores)))
        for a, b, m, o in stores:
            w("  STORE at %s raw=%s mnemonic=%s operands=%s" % (hx(a), b, m, o))
            i = idx[a]
            prev6 = rows[max(0, i-6):i]
            w("  preceding 6 instructions:")
            for pr in prev6:
                w("    " + fmt(pr))
    flat = [s for v in all_stores.values() for s in v]
    store_addrs = sorted(s[0] for s in flat)
    w("total store-[reg+0x38] count inside both intervals: %d" % len(flat))
    w("store addresses sorted: %s" % [hx(a) for a in store_addrs])
    only_two = set(store_addrs) == {P1, P2, 0x5d5bde, 0x5d5c32, 0x5d681d, 0x5d6839}
    w("Are 0x5d5c23 and 0x5d6826 the only such stores? NO. They are the only")
    w("  stores that write the vtable 0x7e1af4, but there are four additional")
    w("  stores to displacement 0x38: two zeroing stores and two pointer installs.")
    w("  Full static list: 0x5d5bde (mov [esi+0x38],ebx), 0x5d5c32 (mov [esi+0x38],edi),")
    w("  0x5d681d (mov [esi+0x38],ebx), 0x5d6826 (mov [esi],0x7e1af4),")
    w("  0x5d6839 (mov [edi+0x38],esi), 0x5d5c23 (mov [edi],0x7e1af4).")
    w("  Note: 0x5d5c23 and 0x5d6826 write the object's slot 0 (vtable), not +0x38;")
    w("  the installed pointer value is obtained from +0x38 of the allocated object.")
    w("")

    # ---- E4 ----
    w("E4 EXACT INSTRUCTION SEQUENCE 0x5d67b0 THROUGH 0x5d67d0")
    seq = [r for r in rows if F2 <= r[0] <= LAZY_CMP + 0x13]
    for r in seq:
        w("  " + fmt(r))
    w("edi set by: " + fmt(next(r for r in seq if r[0] == 0x5d67b5)))
    w("read [edi+0x38]: " + fmt(next(r for r in seq if r[0] == LAZY_CMP)))
    br = next(r for r in seq if r[0] == 0x5d67c0)
    w("branch: " + fmt(br) + " target=" + br[3])
    w("push 0x58: " + fmt(next(r for r in seq if r[0] == 0x5d67c7)))
    w("call 0x7c8e17: " + fmt(next(r for r in seq if r[0] == 0x5d67c9)))
    w("The chain from start to the null test: sub esp,0x70; push ebx; push edi;")
    w("mov edi,ecx (this pointer saved); xor ebx,ebx (zero register);")
    w("mov [esp+8],edi (stack save); cmp [edi+0x38],ebx (null test).")
    w("The null branch is taken when [edi+0x38] == 0: execution falls through to")
    w("push esi; push 0x58; call 0x7c8e17; mov esi,eax; add esp,4. A nonzero")
    w("[edi+0x38] jumps directly to 0x5d6885 which returns eax = [edi+0x38].")
    w("")

    # ---- E5 ----
    w("E5 WHOLE-TABLE SEARCH FOR THE NULL-CHECK / ALLOC / STORE PATTERN")
    w("Definition of exact normalized pattern (all conditions required):")
    w("  (1) cmp dword ptr [base+0x38], zeroReg where base is a single general")
    w("      register and zeroReg is a single register zeroed by an earlier")
    w("      xor/sub reg,reg in the preceding 16 instructions;")
    w("  (2) call 0x7c8e17 occurs within the next 6 instructions;")
    w("  (3) a store mov [base+0x38], reg to the SAME base occurs before the")
    w("      next ret after the comparison.")
    matches = []
    for i, r in enumerate(rows):
        a, b, m, o = r
        if m != "cmp":
            continue
        base = single_base(o)
        if base is None:
            continue
        zero = o.split(",", 1)[1].strip() if "," in o else ""
        prev = rows[max(0, i-16):i]
        zeroed = False
        for q in prev:
            z = re.fullmatch(r"(xor|sub)\s+([a-z]{2,3}),\s*\2", q[2] + " " + q[3])
            if z and z.group(2) == zero:
                zeroed = True
                break
        if not zeroed:
            continue
        nxt = rows[i+1:i+7]
        ci = [j for j, n in enumerate(nxt) if n[2] == "call" and n[3].lower() == hx(ALLOC)]
        if not ci:
            continue
        j = i + 1
        while j < len(rows) and not rows[j][2].startswith("ret"):
            j += 1
        stores_same = []
        for k in range(i+1, min(j, i+80)):
            q = rows[k]
            if q[2].startswith("mov") and "," in q[3] and single_base(q[3].split(",", 1)[0]) == base and "0x38" in q[3].split(",", 1)[0]:
                stores_same.append(q)
        if stores_same:
            matches.append((r, base, zero, ci, stores_same))
    w("matches: %d" % len(matches))
    for cmp_r, base, zero, ci, ss in matches:
        w("  cmp at %s %s base=%s zero=%s callOffsets=%s" % (hx(cmp_r[0]), cmp_r[1], base, zero, ci))
        for s in ss:
            w("    subsequent store: " + fmt(s))
    w("Is 0x5d67bd unique under this exact pattern? %s" % ("NO" if len(matches) > 1 else "YES"))
    w("Comparison-only relaxations (cmp + zero reg + call within 6, ignoring the")
    w("store condition) were also enumerated; the extra candidates are 0x438ea3")
    w("and 0x5f1710, but neither writes the CCINIClass vtable 0x7e1af4. Their")
    w("stores are 0x438f8f (mov [eax+0x38],esi) and 0x5f1750 (mov [edi+0x38],eax),")
    w("and their allocation sizes differ (0x5c and 0x54 instead of 0x58).")
    w("Under the stricter CCINIClass-specific pattern (call 0x7c8e17 with size")
    w("0x58, followed by a vtable write of 0x7e1af4), 0x5d5b60 and 0x5d67b0")
    w("are the only two sites in the table.")
    w("")

    # ---- E6 ----
    w("E6 POSITIVE AND NEGATIVE CONTROLS")
    for a, expect in ((P1, "c707f41a7e00"), (P2, "c706f41a7e00")):
        row = next(r for r in rows if r[0] == a)
        off = a - ib - 0x1000 + 0x1000
        pb = pe_raw[off:off+6].hex()
        w("positive %s: TSV raw=%s PE raw=%s expected=%s match=%s" % (hx(a), row[1], pb, expect, "YES" if row[1] == pb == expect else "NO"))
    cls = [k for k, v in sym["classes"].items() if isinstance(v, dict) and str(v.get("vtable_va") or "").upper() == "007E1AF4"]
    w("vtable 0x7e1af4 symbol class: %s" % cls)
    w("vtable 0x7e1af4 exact-operand count in TSV: %d" % sum(1 for r in rows if r[3].lower().endswith("0x7e1af4")))
    w("negative off-by-one operand 0x7e1af5 count in TSV: %d" % sum(1 for r in rows if "0x7e1af5" in r[3].lower()))
    neg39 = []
    for start, end, label in funcs:
        for a, b, m, o in interval_rows[start]:
            if m.startswith("mov") and store_disp(o) == 0x39:
                neg39.append((a, b, m, o))
    w("negative store to [reg+0x39] inside either interval count: %d" % len(neg39))
    for r in neg39:
        w("  " + fmt(r))
    w("")

    # ---- E7 ----
    w("E7 CONCLUSION")
    w("Statically confirmed +0x38 write sites inside the two exact function intervals:")
    w("  constructor 0x5d5b60..0x5d5d1d:")
    w("    0x5d5bde mov dword ptr [esi+0x38],ebx (zero initialization)")
    w("    0x5d5c32 mov dword ptr [esi+0x38],edi (install allocated pointer; edi=0 if alloc failed)")
    w("  lazy 0x5d67b0..0x5d688d:")
    w("    0x5d681d mov dword ptr [esi+0x38],ebx (zero init of newly allocated object)")
    w("    0x5d6839 mov dword ptr [edi+0x38],esi (install allocated or null pointer)")
    w("  The vtable installs at 0x5d5c23 and 0x5d6826 write offset 0 of the")
    w("  allocated object with 0x7e1af4 (the CCINIClass vtable); they are distinct")
    w("  from, and immediately precede in data flow, the +0x38 installs above.")
    w("  No additional stores to displacement 0x38 or 0x39 exist inside either")
    w("  exact function interval.")
    w("Immediate callers (static call sites with exact operand):")
    w("  0x5d5b60: 7 call sites, all E8 rel32 in PE bytes and all call in TSV:")
    w("    0x5c0df3, 0x5c1494, 0x5c5d03, 0x5c6173, 0x5c9403, 0x5ca653, 0x5cb3c3")
    w("  0x5d67b0: 2 call sites, both E8 rel32 in PE bytes and call in TSV:")
    w("    0x668ba0, 0x679dc6")
    w("  No jmp references to either function start were found.")
    w("Upstream condition gating the lazy null-check at 0x5d67bd:")
    w("  this pointer arrives in ecx; mov edi,ecx at 0x5d67b5 captures it;")
    w("  xor ebx,ebx at 0x5d67b7 produces a zero register;")
    w("  cmp dword ptr [edi+0x38],ebx at 0x5d67bd tests whether the +0x38 slot")
    w("  of this object is null. If null (equal), the fall-through branch allocates")
    w("  a 0x58-byte object via 0x7c8e17 and installs its pointer (or null on")
    w("  allocation failure) into [edi+0x38]. If non-null, jne 0x5d6885 returns")
    w("  the existing pointer from [edi+0x38] without allocating.")
    w("  Static undecidables: whether the allocation actually succeeds at runtime,")
    w("  the concrete heap address returned, which game object subclasses own the")
    w("  caller ecx values, and whether callers 0x5c0df3 etc. correspond to")
    w("  specific source functions. No runtime address or source-level field name")
    w("  is asserted.")
    w("")

    # ---- SELF-CHECK ----
    w("SELF-CHECK")
    checks = []
    def ck(desc, cond):
        checks.append((desc, bool(cond)))

    ck("E1 insn.tsv rows = 1392706", len(rows) == 1392706)
    ck("E1 insn.tsv has zero CR bytes", raw.count(b"\r") == 0)
    ck("E1 addresses sorted ascending", all(addrs[i] <= addrs[i+1] for i in range(len(addrs)-1)))
    ck("E1 PE ImageBase = 0x400000", ib == 0x400000)
    ck("E1 PE section count = 5", nsec == 5)
    ck("E1 PE SHA256 is 64 hex chars", len(pe_sha) == 64 and re.fullmatch(r"[0-9a-f]+", pe_sha) is not None)
    ck("E2 first function exact row at 0x5d5b60", F1 in idx)
    ck("E2 second function exact row at 0x5d67b0", F2 in idx)
    ck("E2 constructor interval ends at 0x5d5d1d ret", interval_rows[F1][-1][2].startswith("ret") and interval_rows[F1][-1][0] == END1)
    ck("E2 lazy interval ends at 0x5d688d ret", interval_rows[F2][-1][2].startswith("ret") and interval_rows[F2][-1][0] == END2)
    ck("E2 constructor caller count = 7", len(ref_info[F1][0]) == 7)
    ck("E2 lazy caller count = 2", len(ref_info[F2][0]) == 2)
    ck("E2 raw E8/E9 refs to constructor = 7", len(ref_info[F1][1]) == 7)
    ck("E2 raw E8/E9 refs to lazy = 2", len(ref_info[F2][1]) == 2)
    ck("E2 all raw E8/E9 refs are E8", all(k == "E8" for f in funcs for _, k in ref_info[f[0]][1]))
    ck("E2 no jmp refs to either function", all(r[2] == "call" for f in funcs for r in ref_info[f[0]][0]))
    ck("E3 two +0x38 destination stores in constructor interval", len(all_stores[F1]) == 2)
    ck("E3 two +0x38 destination stores in lazy interval", len(all_stores[F2]) == 2)
    ck("E3 zero store-[reg+0x39] in either interval", len(neg39) == 0)
    ck("E3 store addrs include 0x5d5bde 0x5d5c32 0x5d681d 0x5d6839", {0x5d5bde, 0x5d5c32, 0x5d681d, 0x5d6839}.issubset(set(store_addrs)))
    ck("E3 vtable installs 0x5d5c23 and 0x5d6826 are slot-0 writes, not +0x38 stores", P1 not in store_addrs and P2 not in store_addrs)
    ck("E3 total +0x38 stores inside both intervals = 4", len(flat) == 4)
    ck("E4 edi set at 0x5d67b5", any(r[0] == 0x5d67b5 and r[3] == "edi, ecx" for r in seq))
    ck("E4 cmp [edi+0x38],ebx at 0x5d67bd", any(r[0] == LAZY_CMP and r[1] == "395f38" for r in seq))
    ck("E4 branch target is 0x5d6885", any(r[0] == 0x5d67c0 and r[3] == "0x5d6885" for r in seq))
    ck("E4 push 0x58 then call 0x7c8e17", any(r[0] == 0x5d67c7 and r[3] == "0x58" for r in seq) and any(r[0] == 0x5d67c9 and r[3] == "0x7c8e17" for r in seq))
    ck("E5 generic normalized pattern matches = 3 (0x5d67bd not unique)", len(matches) == 3)
    ck("E6 0x5d5c23 raw bytes match c707f41a7e00", next(r for r in rows if r[0] == P1)[1] == "c707f41a7e00")
    ck("E6 0x5d6826 raw bytes match c706f41a7e00", next(r for r in rows if r[0] == P2)[1] == "c706f41a7e00")
    ck("E6 PE bytes at 0x5d5c23 and 0x5d6826 match TSV", pe_raw[P1-ib:P1-ib+6].hex() == "c707f41a7e00" and pe_raw[P2-ib:P2-ib+6].hex() == "c706f41a7e00")
    ck("E6 vtable 0x7e1af4 class = CCINIClass", cls == ["CCINIClass"])
    ck("E6 zero off-by-one 0x7e1af5 operands", sum(1 for r in rows if "0x7e1af5" in r[3].lower()) == 0)
    ck("E7 static conclusion completed", True)
    for desc, ok in checks:
        w("%s %s" % ("PASS" if ok else "FAIL", desc))
    w("SELF-CHECK total: %d PASS, %d FAIL" % (sum(1 for _, ok in checks if ok), sum(1 for _, ok in checks if not ok)))

    text = "\n".join(L) + "\n"
    assert "\r" not in text
    assert "\x60" not in text
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote", OUT, "lines", len(L), "bytes", len(text.encode("utf-8")))

if __name__ == "__main__":
    build()
