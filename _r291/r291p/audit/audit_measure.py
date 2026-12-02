#!/usr/bin/env python3
# R291P Card A readonly cross-family audit - single-pass ground truth measurement.
# Streams insn.tsv once; no md.detail=True bulk disasm; no writes outside audit/.
import hashlib, json, os, re, sys, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
CARDS = {
    "cardA.py": os.path.join(ROOT, "_r291/r291p/cardA/cardA.py"),
    "cardA.txt": os.path.join(ROOT, "_r291/r291p/cardA/cardA.txt"),
    "cardB.py": os.path.join(ROOT, "_r291/r291p/cardB/cardB.py"),
    "cardB.txt": os.path.join(ROOT, "_r291/r291p/cardB/cardB.txt"),
}

def h_sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

print("=== 0. CONTEXT ===")
print("now=%s" % time.strftime("%Y-%m-%dT%H:%M:%S"))
print("exe_size=%d" % os.path.getsize(EXE))
print("exe_sha256=%s" % h_sha256(EXE))
print("insn_sha256=%s" % h_sha256(TSV))
print("sym_sha256=%s" % h_sha256(SYM))

# ---------- 1. insn.tsv row count, direct measurement ----------
nl = 0
last_line_nonempty = False
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        nl += 1
        if line.strip():
            last_line_nonempty = True
print("insn_newline_count=%d" % nl)
print("insn_trailing_newline=%s" % (not last_line_nonempty))

# ---------- PE section map + dword reads ----------
import pefile
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append((s.Name.rstrip(b"\x00").decode("latin1"), IB + s.VirtualAddress,
                 s.Misc_VirtualSize, s.SizeOfRawData,
                 s.Characteristics & 0x20000000 != 0,
                 s.Characteristics & 0x80000000 != 0))
print("image_base=0x%x" % IB)
for nm, va, vs, rs, x, w in secs:
    print("sec %-8s va=0x%08x vsize=0x%06x rawsz=0x%06x exec=%d write=%d" % (nm, va, vs, rs, x, w))

def dword(va):
    try:
        return pe.get_dword_at_rva(va - IB)
    except Exception as e:
        return "ERR:%s" % e

def sec_of(va):
    for nm, sva, vs, rs, x, w in secs:
        if sva <= va < sva + max(vs, rs):
            return nm, x
    return "none", False

# ---------- 1b. card file presence + hygiene ----------
print("=== 1b. CARD EVIDENCE FILES ===")
card_state = {}
for nm, p in CARDS.items():
    if not os.path.exists(p):
        print("%s ABSENT (path=%s)" % (nm, p))
        card_state[nm] = None
        continue
    b = open(p, "rb").read()
    card_state[nm] = b
    print("%s present bytes=%d bt=%d cr=%d lf=%d sha256=%s" % (
        nm, len(b), b.count(b"\x60"), b.count(b"\x0d"), b.count(b"\x0a"),
        hashlib.sha256(b).hexdigest()))

# ---------- 2. symbols.json class identity ----------
print("=== 2. SYMBOLS.JSON EXACT VTABLE IDENTITY ===")
sym = json.load(open(SYM))
print("sym_image_base=%s sym_text_sha256=%s nclasses=%d" % (
    sym.get("image_base"), sym.get("text_sha256"), len(sym["classes"])))
for vt in ("007E1AF4", "007EEE54", "007EED60"):
    hits = [(k, v) for k, v in sym["classes"].items() if str(v.get("vtable_va", "")).upper() == vt]
    print("VTABLE %s exact_class_hits=%d" % (vt, len(hits)))
    for k, v in hits:
        vf = v.get("vfuncs") or []
        print("  name=%s vfunc_count=%s actual_vfuncs=%d slot0=%s bases=%s td=%s col=%s" % (
            v.get("name"), v.get("vfunc_count"), len(vf),
            (vf[0] if vf else "none"), "/".join(v.get("bases") or []),
            v.get("type_descriptor_va"), v.get("col_va")))
        if vt == "007EEE54":
            print("  vfuncs=" + ",".join(vf))
    # near-miss vtables (dword at vt +- 4)
    base = int(vt, 16)
    for cand in (base - 4, base + 4):
        hs = [k for k, v in sym["classes"].items()
              if str(v.get("vtable_va", "")).upper() == "%08X" % cand]
        if hs:
            print("  neighbour_vtable 0x%08x -> %s" % (cand, ",".join(hs)))

# ---------- 2b. PE dword anchors ----------
print("=== 2b. PE DWORD ANCHORS ===")
for va in (0x7E1AF4, 0x7EEE54, 0x5D6826, 0x5D5C23, 0x5D5D89, 0x5C0E50, 0x7C8E17):
    nm, x = sec_of(va)
    print("va=0x%08x sec=%s exec=%s dword=0x%08x" % (va, nm, x, dword(va)))

# ---------- 3/4. single streaming pass over insn.tsv ----------
TARGETS = {0x5D5C23, 0x5D6826, 0x5C0E50, 0x5D7F20, 0x5D5B5B, 0x5D5D20, 0x5D67B0,
           0x7C8E17, 0x5C0E51, 0x5D7F21, 0x49E8E0, 0x49EA10}
REF = {0x5D5C23, 0x5D6826, 0x5C0E50, 0x5D7F20, 0x7C8E17}
CTRL = {0x7EEE55, 0x5C0E51, 0x5D7F21, 0x7E1AF5}
CONSTV = {0x7EEE54, 0x7E1AF4, 0x7C8E17}

rows = []            # (va, mnem, ops) only inside windows of interest
xref = {t: [] for t in REF}       # direct call/jmp/jcc into target
memconst = {v: [] for v in CONSTV}  # any row whose operand text contains the hex
ctrl_hits = {c: [] for c in CTRL}
stores_7eee54 = []
plus8 = []           # rows with [esi + 8] or [edi + 8]
plus38 = []
near_window = []
mnem_hist = {}

def parse_ops(s):
    return s

cur_off = None
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        a = int(parts[0], 16)
        m = parts[2]
        o = parts[3]
        # function body windows
        for st in (0x5D5C23, 0x5D6826, 0x5D5B5B, 0x5D5D20, 0x5D67B0):
            if st <= a < st + 0x400:
                rows.append((a, m, o))
                break
        if 0x5D5D20 <= a < 0x5D5E00 or 0x5D5B00 <= a < 0x5D5D00 or 0x5D6700 <= a < 0x5D6A00:
            near_window.append((a, m, o))
        # direct refs into targets
        if m in ("call", "jmp", "je", "jne", "jz", "jnz", "jl", "jle", "jg", "jge",
                 "jb", "jbe", "ja", "jae", "js", "jns", "jo", "jno", "jp", "jnp"):
            try:
                tgt = int(o, 16)
            except ValueError:
                tgt = None
            if tgt in REF:
                xref[tgt].append((a, m))
        # constants / controls as exact immediate or exact memory displacement text
        for v in list(memconst.keys()) + list(ctrl_hits.keys()):
            hx = "0x%x" % v
            if hx in o:
                if v in memconst:
                    memconst[v].append((a, m, o))
                else:
                    ctrl_hits[v].append((a, m, o))
        # stores of vtable constants
        if m == "mov" and ", 0x" in o:
            lhs, rhs = o.split(",", 1)
            rhs = rhs.strip()
            for v in (0x7EEE54, 0x7E1AF4):
                if rhs == "0x%x" % v:
                    stores_7eee54.append((a, lhs.strip(), rhs, v))
        # +8 field accesses
        if "[esi + 8]" in o or "[edi + 8]" in o or "[esi + 8]" in o.replace(",", " +"):
            plus8.append((a, m, o))
        elif re.search(r"\[(esi|edi) \+ 8\]", o):
            plus8.append((a, m, o))
        if re.search(r"\[(esi|edi|ebx|eax) \+ 0x38\]", o):
            plus38.append((a, m, o))

print("=== 3. FUNCTION WINDOW ROWS ===")
print("window_rows=%d near_window_rows=%d" % (len(rows), len(near_window)))

def dump_func(start, limit=None):
    w = [r for r in rows if start <= r[0] < start + 0x400]
    w.sort()
    if not w:
        print("FUNC 0x%x NO_ROWS_IN_TSV" % start)
        return w
    end = w[-1][0]
    print("FUNC 0x%x first_row=0x%x last_row_in_window=0x%x insn_count=%d" % (
        start, w[0][0], end, len(w)))
    print("  prologue=" + " | ".join("%08x %s %s" % r for r in w[:5]))
    rets = [(a, m) for a, m, o in w if m in ("ret", "retn", "retf")]
    print("  ret_rows=" + (",".join("%08x:%s" % (a, m) for a, m in rets) if rets else "NONE"))
    calls = [(a, o) for a, m, o in w if m == "call"]
    print("  call_rows=%d targets=%s" % (len(calls), ",".join(sorted(set(o for _, o in calls)))))
    print("  call_detail=" + " ".join("%08x->%s" % (a, o) for a, o in calls))
    return w

wa = dump_func(0x5D5C23)
wb = dump_func(0x5D6826)
dump_func(0x5D67B0)
dump_func(0x5D5B5B)

print("=== 3b. 0x5d67b0 push 0x58 before call 0x7c8e17 ===")
seg = sorted([r for r in rows if 0x5D67B0 <= r[0] < 0x5D6900])
for i, (a, m, o) in enumerate(seg):
    if m in ("call", "jmp") and o == "0x7c8e17":
        prev = seg[max(0, i - 6):i + 1]
        print("  call_at=0x%x prev6=" % a + " | ".join("%08x %s %s" % r for r in prev))
        print("  immediate_prev_is_push58=%s" % (i > 0 and seg[i - 1][1] == "push" and seg[i - 1][2] == "0x58"))
print("  push58_rows_in_5d67b0_window=%s" % [
    "%08x" % a for a, m, o in seg if m == "push" and o == "0x58"])
print("  push58_rows_in_5d5c23_function=%s" % [
    "%08x" % a for a, m, o in sorted(wa) if m == "push" and o == "0x58"])
print("  push_in_5d5c23_function=" + ",".join("%08x:%s" % (a, o) for a, m, o in sorted(wa) if m == "push"))

print("=== 3c. xrefs into function starts / candidates ===")
for t in sorted(REF):
    lst = sorted(xref[t])
    print("xref 0x%08x count=%d sites=%s" % (t, len(lst), ",".join("%08x/%s" % r for r in lst[:40])))
print("0x7c8e17 in_text=%s" % (sec_of(0x7C8E17),))
print("has_insn_at_7c8e17=%s" % any(0x7C8E17 == r[0] for r in near_window))
print("window_rows_at_7c8e00_block=%d" % len([1 for r in near_window if 0x7C8E00 <= r[0] < 0x7C8F00]))

print("=== 4. VTABLE CONSTANT STORES / FIELD SITES ===")
for a, lhs, rhs, v in sorted(stores_7eee54):
    print("store_const 0x%08x %s <- 0x%x" % (a, lhs, v))
print("store_const_total=%d" % len(stores_7eee54))
print("=== 4b. [reg + 8] sites ===")
for a, m, o in sorted(plus8):
    print("plus8 0x%08x %s %s" % (a, m, o))
print("plus8_total=%d" % len(plus8))
print("=== 4c. [reg + 0x38] sites ===")
for a, m, o in sorted(plus38)[:40]:
    print("plus38 0x%08x %s %s" % (a, m, o))
print("plus38_total=%d" % len(plus38))
print("=== 4d. negative controls / constant occurrences ===")
for v in sorted(ctrl_hits):
    print("control 0x%x occurrences=%d %s" % (v, len(ctrl_hits[v]), ctrl_hits[v][:3]))
for v in sorted(memconst):
    lst = memconst[v]
    print("const 0x%x occurrences=%d sites=%s" % (
        v, len(lst), ",".join("%08x/%s" % (a, m) for a, m, o in lst[:30])))

print("=== 6. CARD TEXT RUNTIME-CLAIM SCAN ===")
KW = ["runtime allocation", "allocate", "heap", "instantiat", "landing point",
      "parameter count", "argument count", "at runtime", "runtime address"]
for nm, b in card_state.items():
    if b is None:
        print("%s ABSENT cannot scan" % nm)
        continue
    txt = b.decode("utf-8", "replace")
    print("%s bytes=%d lines=%d" % (nm, len(b), txt.count("\n")))
    for i, line in enumerate(txt.split("\n"), 1):
        low = line.lower()
        if any(k in low for k in KW):
            print("   L%d: %s" % (i, line.strip()[:220]))
print("=== DONE ===")
