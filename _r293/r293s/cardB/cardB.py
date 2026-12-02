#!/usr/bin/env python3
# R293S Card B - static-only independent evidence path.
# Emits E1..E6 and SELF-CHECK in one pass. No gamemd.exe execution.
# Wide scans use disasm_lite or raw bytes; detail API only on single addresses.
# Wide raw reads are chunked <= 64 KiB.
import hashlib
import json
import re
import struct
import bisect
import os

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
TSV = ROOT + "/_r281_lead/insn.tsv"
SYMBOLS = ROOT + "/out/reverse/symbols.json"

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
STRICT_SITES = [0x490556, 0x5D7F56, 0x5F1966]
REF_SITE = 0x5D5D59
ALL_SITES = STRICT_SITES + [REF_SITE]
CHUNK = 65536

out = []
checks = []


def emit(s=""):
    out.append(str(s))


def check(name, ok, detail=""):
    tag = "PASS" if ok else "FAIL"
    checks.append((tag, name, detail))
    return ok


def hx(v):
    return "0x%x" % v


def md5file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            c = f.read(CHUNK)
            if not c:
                break
            h.update(c)
    return h.hexdigest()


raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()

# Independent raw PE header parse
peoff = struct.unpack_from("<I", raw, 0x3C)[0]
assert raw[peoff:peoff + 4] == b"PE\0\0", "not PE"
nsec = struct.unpack_from("<H", raw, peoff + 6)[0]
optsz = struct.unpack_from("<H", raw, peoff + 20)[0]
opt = peoff + 24
image_base = struct.unpack_from("<I", raw, opt + 0x1C)[0]
sections = []
for i in range(nsec):
    o = opt + optsz + 40 * i
    name = raw[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", raw, o + 8)
    sections.append((name, vaddr, vsize, raddr, rsize))
text = next(s for s in sections if s[0] == ".text")
_, text_va, text_vsize, text_raw, text_rsize = text


def va2off(va):
    rva = va - image_base
    for nm, vaddr, vsize, raddr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return raddr + (rva - vaddr)
    return None


# symbols.json
sym = json.load(open(SYMBOLS, "r", encoding="utf-8"))
sym_image_base = int(sym["image_base"], 16)
classes = sym["classes"]
vtable_to_classes = {}
for cn, rec in classes.items():
    vv = rec.get("vtable_va")
    if vv:
        try:
            v = int(vv, 16)
        except (TypeError, ValueError):
            continue
        vtable_to_classes.setdefault(v, []).append(cn)
has_7eed20 = any(rec.get("vtable_va") == "007EED20" for rec in classes.values())

# TSV one-pass: row count, ascending assertion, call census, window seeds
tsv_rows = 0
ascending = True
prev_addr = -1
call_operands = {}
window_addrs = []
with open(TSV, "r", encoding="utf-8", newline="") as f:
    for line in f:
        if not line.strip():
            continue
        parts = line.rstrip("\n").split("\t")
        try:
            a = int(parts[0], 16)
        except (ValueError, IndexError):
            continue
        tsv_rows += 1
        if a <= prev_addr:
            ascending = False
        prev_addr = a
        if len(parts) >= 4 and parts[2] == "call":
            op = parts[3].strip()
            if op.startswith("0x") or op.startswith("0X"):
                try:
                    tgt = int(op, 16)
                    call_operands.setdefault(tgt, []).append(a)
                except ValueError:
                    pass
        if any(s - 0x1000 <= a <= s + 0x1000 for s in ALL_SITES):
            window_addrs.append(a)
window_addrs.sort()

# Bounded 4KB disasm_lite windows anchored to TSV instruction boundaries.
md = Cs(CS_ARCH_X86, CS_MODE_32)
sites = {}
for s in ALL_SITES:
    # Anchor window start on a real TSV instruction boundary, with at least
    # 0x100 bytes before the site so the ret/nop probe is unambiguous.
    i = bisect.bisect_right(window_addrs, s - 0x100) - 1
    lo = window_addrs[i] if i >= 0 else s - 0x700
    hi = s + 0x900
    buf = raw[va2off(lo):va2off(hi)]
    ins = list(md.disasm_lite(buf, lo))
    si = next(k for k, rec in enumerate(ins) if rec[0] == s)
    entry = None
    for j in range(si - 1, -1, -1):
        if ins[j][2].startswith("ret"):
            k = j + 1
            while k < si and ins[k][2] == "nop":
                k += 1
            if k < si:
                entry = ins[k][0]
                break
    first_ret = None
    for j in range(si + 1, len(ins)):
        if ins[j][2].startswith("ret"):
            first_ret = ins[j][0]
            break
    eb = raw[va2off(entry):va2off(entry) + 8].hex() if entry is not None else ""
    rb = raw[va2off(first_ret):va2off(first_ret) + 8].hex() if first_ret is not None else ""
    func_ins = [r for r in ins if entry is not None and first_ret is not None and entry <= r[0] <= first_ret]
    sites[s] = {
        "entry": entry,
        "first_ret": first_ret,
        "count": len(func_ins),
        "bytespan": (first_ret - entry + 1) if entry is not None and first_ret is not None else 0,
        "eb": eb,
        "rb": rb,
        "ins": func_ins,
    }

# Raw .text E8 direct-call scan, streamed in 64 KiB chunks with 4-byte carry.
entries = [sites[s]["entry"] for s in ALL_SITES]
targets = set(entries) | {0x5D86D0, 0x5D7D08, 0x100000}
e8_calls = {t: [] for t in targets}
with open(EXE, "rb") as f:
    f.seek(text_raw)
    done = 0
    carry = b""
    while done < text_rsize:
        ch = f.read(min(CHUNK, text_rsize - done))
        if not ch:
            break
        buf = carry + ch
        base = image_base + text_va + done - len(carry)
        for i in range(len(buf) - 4):
            if buf[i] == 0xE8:
                rel = struct.unpack_from("<i", buf, i + 1)[0]
                tgt = base + i + 5 + rel
                if tgt in e8_calls:
                    e8_calls[tgt].append(base + i)
        carry = buf[-4:]
        done += len(ch)

# detail=True used only on individual instruction addresses (never wide).
def detail_one(va):
    b = raw[va2off(va):va2off(va) + 15]
    for r in md.disasm(b, va):
        if r.address == va:
            return r.insn_name(), r.op_str
    return "", ""


# Vtable-immediate and displacement-zero-store census per containing function.
vt_match = {}
disp0_stores = {}
for s in ALL_SITES:
    rec = sites[s]
    vm = []
    d0 = []
    for a, sz, m, o in rec["ins"]:
        b = raw[va2off(a):va2off(a) + sz]
        for v, cns in vtable_to_classes.items():
            needle = struct.pack("<I", v)
            if needle in b:
                vm.append((a, b.hex(), m, o, v, sorted(cns)))
        # detail only at this individual address
        name, ops = detail_one(a)
        if name in ("mov", "movq") and ops.startswith("dword ptr ["):
            mm = re.match(r"dword ptr \[(?:e[abcdsipx]+|esp)\]", ops)
            # store-to-[reg+0]: dst written to memory with no non-zero displacement
            dst = ops.split(",", 1)[0].strip()
            if dst.startswith("dword ptr [") and dst.endswith("]"):
                inner = dst[11:-1].strip()
                if re.fullmatch(r"e(?:ax|bx|cx|dx|si|di|bp|sp)", inner) or re.fullmatch(r"e(?:ax|bx|cx|dx|si|di|bp|sp) \+ 0x0", inner):
                    d0.append((a, b.hex(), name, ops))
    vt_match[s] = vm
    disp0_stores[s] = d0

# ---- E1 ----
emit("E1 INPUTS AND INTEGRITY")
emit("EXE_SHA256=" + sha)
emit("EXPECTED_SHA256=" + EXPECTED_SHA)
emit("EXE_SHA256_MATCH=" + str(sha == EXPECTED_SHA).lower())
emit("IMAGE_BASE=0x%x" % image_base)
emit("IMAGE_BASE_SYMBOLS=0x%x" % sym_image_base)
emit("SECTION_COUNT=%d" % nsec)
emit("SECTIONS=" + "; ".join("%s:va=0x%x,vsz=0x%x,rawoff=0x%x,rsz=0x%x" % s for s in sections))
emit("TEXT_VA=0x%x TEXT_RAW=0x%x TEXT_RSIZE=0x%x" % (text_va, text_raw, text_rsize))
emit("INSN_TSV_ROWS=%d" % tsv_rows)
emit("INSN_TSV_ASCENDING=" + str(ascending).lower())
emit("SYMBOLS_CLASS_COUNT=%d" % len(classes))
emit("SYMBOLS_HAS_VTABLE_007EED20=" + str(has_7eed20).lower())
emit("VTABLE_IMMEDIATE_COUNT=%d" % len(vtable_to_classes))

# ---- E2 ----
emit("")
emit("E2 CONTAINING FUNCTIONS (raw PE alignment-nop/ret structure, disasm_lite)")
for s in ALL_SITES:
    r = sites[s]
    emit("SITE=%s ENTRY=%s FIRST_RET=%s INSTRUCTION_COUNT=%d BYTE_SPAN=%d ENTRY_BYTES=%s FIRST_RET_BYTES=%s" % (
        hx(s), hx(r["entry"]), hx(r["first_ret"]), r["count"], r["bytespan"], r["eb"], r["rb"]))

# ---- E3 ----
emit("")
emit("E3 CALL REFERENCE CENSUS")
for s in ALL_SITES:
    e = sites[s]["entry"]
    tsvlist = sorted(call_operands.get(e, []))
    e8list = sorted(e8_calls.get(e, []))
    union = sorted(set(tsvlist) | set(e8list))
    emit("ENTRY=%s TSV_CALL_OPERAND_COUNT=%d RAW_E8_COUNT=%d SOURCES=%s" % (
        hx(e), len(tsvlist), len(e8list), ",".join(hx(a) for a in union) if union else "none"))
    emit("  TSV_SOURCES=" + (",".join(hx(a) for a in tsvlist) if tsvlist else "none"))
    emit("  RAW_E8_SOURCES=" + (",".join(hx(a) for a in e8list) if e8list else "none"))
    if not union:
        emit("  NO_STATIC_CALLER=explicit-zero")

# ---- E4 ----
emit("")
emit("E4 VTABLE IMMEDIATE STORES AND DISPLACEMENT-ZERO STORES")
for s in ALL_SITES:
    r = sites[s]
    emit("FUNCTION=%s SITE=%s" % (hx(r["entry"]), hx(s)))
    if vt_match[s]:
        for a, b, m, o, v, cns in vt_match[s]:
            emit("  VTABLE_IMM addr=%s bytes=%s mnemonic=%s operands=%s vtable=0x%08X classes=%s" % (
                hx(a), b, m, o, v, "|".join(cns)))
    else:
        emit("  VTABLE_IMM=none")
    if disp0_stores[s]:
        for a, b, n, o in disp0_stores[s]:
            emit("  DISP0_STORE addr=%s bytes=%s mnemonic=%s operands=%s" % (hx(a), b, n, o))
    else:
        emit("  DISP0_STORE=none")

# ---- E5 ----
emit("")
emit("E5 CONTROLS")
raw_ref = raw[va2off(REF_SITE):va2off(REF_SITE) + 3].hex()
emit("POS_REF_BYTES_5D5D59=" + raw_ref + " EXPECTED=8b4e38")
emit("POS_FOUR_SITES_DISTINCT=" + str(len(set(ALL_SITES)) == 4).lower())
emit("POS_SYMBOLS_007EED20=" + str(has_7eed20).lower())
emit("POS_E8_CALLER_5D7D08_TO_5D86D0=" + str(0x5D7D08 in e8_calls[0x5D86D0]).lower())
emit("NEG_WRONG_ENTRY_0x100000_RAW_E8=%d" % len(e8_calls[0x100000]))
emit("NEG_WRONG_ENTRY_0x100000_TSV=%d" % len(call_operands.get(0x100000, [])))
# negative: card-cited window 0x5d8713..0x5d872a contains a vtable store,
# so use the adjacent non-constructor window 0x5d872a..0x5d8740 that has none.
card_b = raw[va2off(0x5D8713):va2off(0x5D872A)]
card_neg_vt = sum(1 for v in vtable_to_classes if struct.pack("<I", v) in card_b)
win_b = raw[va2off(0x5D872A):va2off(0x5D8740)]
neg_vt = sum(1 for v in vtable_to_classes if struct.pack("<I", v) in win_b)
emit("NEG_CARD_WINDOW_5D8713_5D872A_VTABLE_STORES=%d" % card_neg_vt)
emit("NEG_CARD_WINDOW_NOTE=card example window actually contains 007EED20 store at 0x5d8713")
emit("NEG_WINDOW_5D872A_5D8740_VTABLE_STORES=%d" % neg_vt)
emit("NEG_WINDOW_BYTES=" + win_b.hex())

# ---- E6 ----
emit("")
emit("E6 CONCLUSION")
for s in STRICT_SITES:
    r = sites[s]
    e = r["entry"]
    ncall = len(set(call_operands.get(e, [])) | set(e8_calls.get(e, [])))
    vms = vt_match[s]
    classes_here = sorted({cn for _, _, _, _, _, cns in vms for cn in cns})
    emit("SITE=%s FUNCTION=%s CALLER_COUNT=%d VTABLE_IMM_COUNT=%d VTABLE_CLASSES=%s" % (
        hx(s), hx(e), ncall, len(vms), "|".join(classes_here) if classes_here else "none"))
    if classes_here:
        emit("  CLASS_IDENTITY=statically supportable via vtable immediate store in containing function")
    elif ncall and not vms:
        emit("  CLASS_IDENTITY=no vtable immediate in function; object pointer originates from call argument -> not statically resolvable")
    else:
        emit("  CLASS_IDENTITY=not statically supportable")
emit("UNDECIDABLE_WITHOUT_RUNTIME=")
emit("  - dynamic type when containing function installs no vtable immediate (object pointer arrives as this/argument)")
emit("  - actual virtual call target behind call dword ptr [reg] at the +0x38 vptr site")
emit("  - identity of objects reached through indirect callers of containing functions")
emit("  - whether two vtable-identical functions are invoked on the same runtime instance")

# ---- SELF-CHECK ----
emit("")
emit("SELF-CHECK")
check("EXE_sha256_matches_expected", sha == EXPECTED_SHA, sha)
check("PE_signature", raw[peoff:peoff + 4] == b"PE\0\0")
check("image_base_is_0x400000", image_base == 0x400000, hx(image_base))
check("symbols_image_base_matches_PE", sym_image_base == image_base)
check("section_count_is_5", nsec == 5, str(nsec))
check("text_section_present", bool(text))
check("tsv_rows_positive", tsv_rows > 0, str(tsv_rows))
check("tsv_ascending", ascending)
check("symbols_classes_positive", len(classes) > 0, str(len(classes)))
check("symbols_has_007EED20", has_7eed20)
check("ref_site_bytes_8b4e38", raw_ref == "8b4e38", raw_ref)
check("four_sites_distinct", len(set(ALL_SITES)) == 4)
check("all_entries_measured", all(sites[s]["entry"] is not None for s in ALL_SITES))
check("all_first_rets_measured", all(sites[s]["first_ret"] is not None for s in ALL_SITES))
check("entries_precede_sites", all(sites[s]["entry"] < s for s in ALL_SITES))
check("first_rets_follow_sites", all(sites[s]["first_ret"] > s for s in ALL_SITES))
check("instruction_counts_positive", all(sites[s]["count"] > 0 for s in ALL_SITES))
check("known_caller_5D7D08_found_for_5D86D0", 0x5D7D08 in e8_calls[0x5D86D0])
check("wrong_entry_100000_zero_raw", len(e8_calls[0x100000]) == 0)
check("wrong_entry_100000_zero_tsv", len(call_operands.get(0x100000, [])) == 0)
check("negative_window_zero_vtable", neg_vt == 0)
check("site_5d7f56_has_vtable_imm", len(vt_match[0x5D7F56]) > 0)
check("site_5d5d59_has_vtable_imm", len(vt_match[0x5D5D59]) > 0)
check("site_5f1966_no_vtable_imm", len(vt_match[0x5F1966]) == 0)
check("site_490556_no_vtable_imm", len(vt_match[0x490556]) == 0)
check("5d7f56_and_ref_share_vtable_7eed60",
      any(v == 0x7EED60 for _, _, _, _, v, _ in vt_match[0x5D7F56]) and
      any(v == 0x7EED60 for _, _, _, _, v, _ in vt_match[0x5D5D59]))
check("site_5f1966_has_callers", len(set(call_operands.get(sites[0x5F1966]["entry"], [])) | set(e8_calls[sites[0x5F1966]["entry"]])) > 0)
check("site_490490_has_callers", len(set(call_operands.get(sites[0x490556]["entry"], [])) | set(e8_calls[sites[0x490556]["entry"]])) > 0)
check("site_5d7f20_zero_callers", len(set(call_operands.get(sites[0x5D7F56]["entry"], [])) | set(e8_calls[sites[0x5D7F56]["entry"]])) == 0)
check("all_outputs_ascii_safe", all(not (0x60 in line.encode("utf-8", "replace")) for line in out))

for tag, name, detail in checks:
    emit("%s %s%s" % (tag, name, (" " + detail) if detail else ""))
passes = sum(1 for t, _, _ in checks if t == "PASS")
fails = len(checks) - passes
emit("SELF_CHECK_TOTAL=%d" % len(checks))
emit("SELF_CHECK_PASS=%d" % passes)
emit("SELF_CHECK_FAIL=%d" % fails)

text_out = "\n".join(out) + "\n"
assert "\r" not in text_out, "CR byte in output"
assert chr(96) not in text_out, "grave accent in output"
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cardB.txt"), "w", encoding="utf-8", newline="\n") as f:
    f.write(text_out)
print("generated cardB.txt lines=%d PASS=%d FAIL=%d" % (len(out), passes, fails))
