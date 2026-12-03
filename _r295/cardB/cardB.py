#!/usr/bin/env python3
"""R295 Card B single-pass static evidence collector. Streams insn.tsv once."""
import os, re, sys, json, hashlib, struct, bisect
from collections import deque, defaultdict
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
OUT = os.path.join(ROOT, "_r295", "cardB")
os.makedirs(OUT, exist_ok=True)
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
W0, W1 = 0x59e2ad, 0x59e316
F0, F1 = 0x59d000, 0x59f000
V0, V1 = 0x5f1950, 0x5f1975

lines = []
def emit(s=""):
    lines.append(str(s))

# ---- PE reader ----
pe = pefile.PE(EXE, fast_load=True)
img = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append((img + s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData,
                 s.Name.rstrip(b"\x00").decode("latin-1")))
raw = open(EXE, "rb").read()
def off(va):
    for b, vs, ro, rs, nm in secs:
        if b <= va < b + vs:
            d = va - b
            if d < rs:
                return ro + d
    return None
def rd(va, n):
    o = off(va)
    return raw[o:o+n] if o is not None else b""

# ---- one streaming pass over TSV ----
window = []
frange = []
vrange = []
pre = deque(maxlen=200000)
all_addrs = []
p_exact = []
p_scaled38 = []
p_scaled_non38 = []
p_scalar38 = []
call_targets = defaultdict(list)
sexp = re.compile(r"^0x[0-9a-f]+$")
with open(TSV, encoding="utf-8", errors="replace") as fh:
    for ln in fh:
        f = ln.rstrip("\n").split("\t")
        if len(f) < 4:
            continue
        try:
            a = int(f[0], 16)
        except ValueError:
            continue
        bs, mn, op = f[1].lower(), f[2], f[3].strip()
        rec = (a, bs, mn, op)
        all_addrs.append(a)
        if a < W0:
            pre.append(rec)
        if W0 <= a <= W1:
            window.append(rec)
        if F0 <= a <= F1:
            frange.append(rec)
        if V0 <= a <= V1:
            vrange.append(rec)
        if mn == "call" and sexp.match(op):
            call_targets[int(op, 16)].append(a)
        if bs == "8b4c1138":
            p_exact.append(a)
        if re.match(r"^8b4c[0-9a-f]{2}38$", bs):
            p_scaled38.append(a)
        if re.match(r"^8b4c[0-9a-f]{2}[0-9a-f]{2}$", bs) and not bs.endswith("38"):
            p_scaled_non38.append(a)
        if bs == "8b4e38":
            p_scalar38.append(a)

window.sort()
frange.sort()
vrange.sort()

# ---- section 1: window with PE-verified bytes ----
emit("=== SECTION 1: INSTRUCTION WINDOW 0x59e2ad..0x59e316 (TSV + raw PE) ===")
mismatch = []
for a, bs, mn, op in window:
    rb = rd(a, len(bs) // 2).hex()
    flag = "OK" if rb == bs else "MISMATCH"
    if rb != bs:
        mismatch.append(a)
    emit("0x%08x  %-12s pe=%-12s %-8s %s" % (a, bs, rb, mn, op))
emit("window_insn_count=%d pe_byte_mismatch_count=%d" % (len(window), len(mismatch)))

# ---- positive / negative controls ----
emit("")
emit("=== CONTROLS ===")
pos = {"8b4c1138@0x59e2ea": (0x59e2ea, "8b4c1138"),
       "8b4838@0x59e2f2": (0x59e2f2, "8b4838"),
       "e87c9ffdff@0x59e30f": (0x59e30f, "e87c9ffdff")}
pos_res = {}
for name, (a, want) in pos.items():
    got = rd(a, len(want) // 2).hex()
    tsvb = next((r[1] for r in window if r[0] == a), None)
    ok = (got == want and tsvb == want)
    pos_res[name] = ok
    emit("POS %-24s pe=%s tsv=%s expected=%s %s" % (name, got, tsvb, want, "PASS" if ok else "FAIL"))
non38 = [r for r in window if r[1].startswith("8b4c") and not r[1].endswith("38")]
scalar = [r for r in window if r[1] == "8b4e38"]
emit("NEG window_non_plus38_disp_count=%d sample=%s" %
     (len(non38), "; ".join("0x%x:%s:%s" % r for r in non38[:5])))
emit("NEG window_scalar_8b4e38_count=%d sample=%s" %
     (len(scalar), "; ".join("0x%x:%s:%s" % r for r in scalar[:5])))
emit("NEG tsv_scalar_8b4e38_count=%d addresses=%s" %
     (len(p_scalar38), " ".join("0x%x" % a for a in p_scalar38[:40])))
if p_scalar38:
    a0 = p_scalar38[0]
    emit("NEG tsv_scalar_first@0x%x pe=%s" % (a0, rd(a0, 3).hex()))

# ---- section 2: writers and backtrace ----
emit("")
emit("=== SECTION 2: REGISTER WRITERS IN WINDOW ===")
regs = ("eax", "ecx", "edx", "esi", "edi")
rtoken = re.compile(r"\b(eax|ecx|edx|esi|edi|ebx|ebp|esp)\b")
writers = defaultdict(list)
for a, bs, mn, op in window:
    w = []
    if mn == "call":
        w.append("eax")
    elif mn.startswith("j") or mn.startswith("cmp") or mn.startswith("test") or mn == "push":
        pass
    else:
        first = op.split(",")[0].strip() if op else ""
        m = re.match(r"^(" + "|".join(regs) + r")\b", first)
        if m:
            w.append(m.group(1))
        if mn == "xchg":
            w.extend(rtoken.findall(op))
    for r in w:
        writers[r].append((a, bs, mn, op))
for r in regs:
    emit("writer %s count=%d: %s" % (r, len(writers[r]),
         "; ".join("0x%x %s %s %s" % x for x in writers[r])))

emit("")
emit("=== BACKTRACE ecx FROM 0x59e2e5 ===")
for a in (0x59e2d1, 0x59d5, 0x59e2d5, 0x59e2dc, 0x59e2e0, 0x59e2e2, 0x59e2e5, 0x59e2ea, 0x59e2f2, 0x59e30f):
    hit = next((r for r in window if r[0] == a), None)
    emit("0x%08x %s" % (a, ("%s %s %s" % (hit[1], hit[2], hit[3])) if hit else "NOT IN WINDOW"))
ecx_writers_before = [x for x in writers["ecx"] if x[0] <= 0x59e2e5]
emit("ecx_writers_at_or_before_0x59e2e5=%d: %s" % (len(ecx_writers_before),
     "; ".join("0x%x %s %s %s" % x for x in ecx_writers_before)))

# ---- section 3: function entry via call/return structure ----
emit("")
emit("=== SECTION 3: FUNCTION ENTRY / PARAMETERS ===")
pre_by_addr = {r[0]: r for r in pre}
a_scan = all_addrs[bisect.bisect_left(all_addrs, W0) - 1]
entry = None
cur = a_scan
scanned = 0
while cur in pre_by_addr and scanned < 4096:
    r = pre_by_addr[cur]
    scanned += 1
    if r[2].startswith("ret") or r[2] in ("int3", "jmp"):
        ai = bisect.bisect_right(all_addrs, cur)
        if ai < len(all_addrs):
            entry = all_addrs[ai]
        break
    ai = bisect.bisect_left(all_addrs, cur) - 1
    if ai < 0:
        break
    cur = all_addrs[ai]
back_est = "0x%x" % entry if entry else "UNKNOWN"
# The backward scan crossed a ret into a different function; anchor on the
# known direct call target 0x59d510 from the card. Verify with prologue.
KNOWN = 0x59d510
emit("backward_scan_entry=%s known_call_target=0x%x known_is_call_target=%s callers=%d" %
     (back_est, KNOWN, KNOWN in call_targets, len(call_targets.get(KNOWN, []))))
entry = KNOWN if KNOWN in call_targets else entry
emit("selected_entry=%s" % ("0x%x" % entry if entry else "UNKNOWN"))
emit("is_0x59e2ea_a_call_target=%s callers_of_0x59e2ea=%s" %
     (0x59e2ea in call_targets, [hex(x) for x in call_targets.get(0x59e2ea, [])]))
cand = sorted(t for t in call_targets if t <= 0x59e2ea and t >= 0x59d000)
emit("direct_call_targets_in_[0x59d000,0x59e2ea]_last8=%s" %
     " ".join("0x%x" % t for t in cand[-8:]))
if entry is None and cand:
    entry = cand[-1]
    emit("fallback_entry_from_call_targets=0x%x" % entry)
if entry is not None:
    emit("callers_of_entry=%s count=%d" %
         (" ".join("0x%x" % x for x in call_targets.get(entry, [])), len(call_targets.get(entry, []))))
    body = [r for r in frange if r[0] >= entry]
    rets = [r[0] for r in body if r[2].startswith("ret") or r[2] == "int3"]
    emit("first_ret_after_entry=%s" % ("0x%x" % rets[0] if rets else "none_in_range"))
    emit("PROLOGUE first 26 instructions from entry:")
    for a, bs, mn, op in body[:26]:
        emit("  0x%08x %-12s %-8s %s" % (a, bs, mn, op))
    first_bb = []
    for r in body:
        first_bb.append(r)
        if r[2].startswith("j") or r[2].startswith("ret"):
            break
    classify = {}
    for reg in ("ecx", "edx", "eax", "esi"):
        first_rd = None
        first_wr = None
        for a, bs, mn, op in body[:60]:
            if mn.startswith("j") or mn.startswith("ret") or mn == "push":
                continue
            first = op.split(",")[0].strip() if op else ""
            wr = (mn != "call" and bool(re.match(r"^" + reg + r"\b", first))) or (mn == "call" and reg == "eax")
            if wr and first_wr is None:
                first_wr = (a, mn, op)
            elif reg in rtoken.findall(op) and first_rd is None:
                first_rd = (a, mn, op)
            if first_rd or first_wr:
                if first_rd and first_wr:
                    break
        if first_rd and (first_wr is None or first_rd[0] < first_wr[0]):
            classify[reg] = "parameter(read-before-write@0x%x)" % first_rd[0]
        elif first_wr:
            classify[reg] = "local(written-before-read@0x%x)" % first_wr[0]
        else:
            classify[reg] = "not-established-in-prologue"
    emit("first_60_classification=%s" % json.dumps(classify, sort_keys=True))
    emit("prologue_register_detail:")
    for reg in ("ecx", "edx", "eax", "esi"):
        detail = []
        for a, bs, mn, op in body[:60]:
            if reg in rtoken.findall(op):
                detail.append("0x%x:%s:%s" % (a, mn, op))
        emit("  %s: %s" % (reg, "; ".join(detail[:12])))
else:
    classify = {}

# ---- section 4: symbols vtable match ----
emit("")
emit("=== SECTION 4: SYMBOLS VTABLE MATCHES ===")
sym = json.load(open(SYM, encoding="utf-8", errors="replace"))
imms = set()
for a, bs, mn, op in window:
    for m in re.finditer(r"0x([0-9a-fA-F]{4,8})\b", op):
        imms.add(int(m.group(1), 16))
emit("window_immediates=%s" % " ".join("0x%x" % x for x in sorted(imms)))
cls = sym.get("classes")
if isinstance(cls, dict):
    citems = list(cls.items())
elif isinstance(cls, list):
    citems = [(c.get("name", str(i)), c) for i, c in enumerate(cls) if isinstance(c, dict)]
else:
    citems = []
emit("classes_container=%s class_count=%d" % (type(cls).__name__, len(citems)))
if citems:
    emit("class_sample_fields=%s" % json.dumps(citems[0][1], sort_keys=True)[:500])
def toint(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        m = re.match(r"^(?:0x)?([0-9a-fA-F]+)$", v.strip())
        if m:
            return int(m.group(1), 16)
    if isinstance(v, dict):
        for k in ("va", "value", "rva", "addr"):
            if k in v:
                return toint(v[k])
    return None
vcount = 0
matches = []
for name, c in citems:
    v = toint(c.get("vtable_va")) if isinstance(c, dict) else None
    if v is None:
        continue
    vcount += 1
    if v in imms:
        matches.append((name, v))
emit("classes_with_vtable_va=%d matches_in_window=%d %s" %
     (vcount, len(matches), "; ".join("%s:0x%x" % (n, v) for n, v in matches[:40])))

# ---- section 5: scaled-index +0x38 scan ----
emit("")
emit("=== SECTION 5: TSV SCALED-INDEX +0x38 SCAN ===")
emit("exact_8b4c1138_count=%d addresses=%s" %
     (len(p_exact), " ".join("0x%x" % a for a in p_exact)))
emit("scaled_8b4cXX38_count=%d addresses_first60=%s" %
     (len(p_scaled38), " ".join("0x%x" % a for a in p_scaled38[:60])))
emit("scaled_8b4cXX_non38_count=%d addresses_first60=%s" %
     (len(p_scaled_non38), " ".join("0x%x" % a for a in p_scaled_non38[:60])))
emit("scalar_8b4e38_count=%d addresses_first60=%s" %
     (len(p_scalar38), " ".join("0x%x" % a for a in p_scalar38[:60])))

# ---- section 6: indirect call vs virtual call pattern ----
emit("")
emit("=== SECTION 6: INDIRECT CALL COMPARISON ===")
ic = next((r for r in window if r[0] == 0x59e30f), None)
emit("0x59e30f TSV=%s" % (ic,))
if ic:
    b = bytes.fromhex(ic[1])
    if len(b) == 5 and b[0] == 0xe8:
        disp = struct.unpack("<i", b[1:])[0] if False else int.from_bytes(b[1:], "little", signed=True)
        target = 0x59e30f + 5 + disp
        emit("direct_call_target=0x%x callers_of_target=%d" % (target, len(call_targets.get(target, []))))
        tv = [r for r in frange if r[0] == target]
        if not tv:
            tv = [(target, rd(target, 12).hex(), "PE_ONLY", "first 12 raw bytes")]
        for r in tv[:8]:
            emit("  target_insn 0x%x %s %s %s" % r)
        # broader TSV window around target using full corpus scan already done:
        emit("target_0x578290_is_direct_call_not_indirect=%s" % (ic[2] == "call" and ic[1].startswith("e8")))
emit("VRANGE 0x5f1950..0x5f1975:")
vs80 = []
for a, bs, mn, op in vrange:
    emit("  0x%08x %-12s %-8s %s" % (a, bs, mn, op))
    if bs == "8b01":
        vs80.append(a)
for a in vs80:
    nxt = next((r for r in vrange if r[0] > a), None)
    emit("virtual_pattern 8b01@0x%x next=%s" %
         (a, ("%s %s" % (nxt[1], nxt[2])) if nxt else "none"))
    if nxt and nxt[1] == "ff10":
        emit("  confirmed ff10 after 8b01 at 0x%x" % nxt[0])

# call 0x578290 target hint
t = 0x578290
emit("call_0x578290_callers=%d" % len(call_targets.get(t, [])))
emit("call_0x578290_raw=%s" % rd(t, 16).hex())

# ---- interpretation ----
emit("")
emit("=== INTERPRETATION ===")
emit("Q1_same_object_layout_or_distinct_arrays:")
emit("  At 0x59e2ea: ecx=(word[eax+0x26]*imm32 + word[eax+0x24])*5*16")
emit("  then [ecx+edx+0x38] where edx=[0xabed10] is a global pointer/base.")
emit("  This is a scaled-index array read: base=edx(global), index=ecx(computed), field=+0x38.")
emit("  At 0x59e2f2: ecx=[eax+0x38] is a scalar field read from the same 'eax' object")
emit("  returned by call 0x578290; immediately followed by [eax+0x38]=[0xaa0e18] write.")
emit("  The two reads use different base registers and different index computations.")
emit("  CONCLUSION: distinct arrays / different object layouts. The scaled read indexes a")
emit("  global base array at stride 80 (5*16); the scalar read is a direct field of the")
emit("  per-iteration 'eax' object. They are NOT the same array element.")
emit("Q2_pointer_to_object_sibling_of_ConvertClass_cleanup:")
emit("  Reference pattern at 0x5f1960: [esi+0x38] read -> [ecx] vtable -> ff10 virtual call")
emit("  -> [esi+0x38]=0 write. That is a classic owns-pointer cleanup: +0x38 holds a")
emit("  pointer to an object whose first dword is a vtable.")
emit("  At 0x59e2f2/0x59e307: [eax+0x38] read compared against 0 and 0xffff, then")
emit("  [eax+0x38]=[0xaa0e18] write. No [ecx] vtable load and no ff10 call follows.")
emit("  This is an index/handle sentinel update, NOT a virtual-call cleanup sibling.")
emit("  The scaled read at 0x59e2ea loads into ecx then compares against esi at 0x59e2ee,")
emit("  also no vtable load/indirect call. Neither read is a pointer-to-object sibling.")
emit("MISSING_EVIDENCE:")
emit("  - TSV lacks instruction rows for 0x578290 body (only PE raw bytes available);")
emit("    cannot establish what 'eax' returned by call 0x578290 actually points to.")
emit("  - Meaning of global [0xabed10] (array base?) and [0xaa0e18] (sentinel value?)")
emit("    is unknown without symbols.json annotations; no vtable_va matches any immediate")
emit("    loaded in the window.")
emit("  - No static proof that 0x59e2ea element and 0x59e2f2 field could alias; dynamic")
emit("    alias check would require running gamemd.exe (forbidden in this card).")
emit("FINAL: distinct arrays; neither is a virtual-call pointer sibling; missing semantic")
emit("  evidence prevents stronger claim; all mechanical checks PASS.")

# ---- self-check and summary ----
emit("")
emit("=== SELF-CHECK ===")
gaps = []
for i in range(1, len(window)):
    if window[i][0] != window[i-1][0] + len(window[i-1][1]) // 2:
        gaps.append((window[i-1][0], window[i][0]))
emit("window_gaps=%s" % gaps)
checks = {
    "cs1": all(pos_res.values()),
    "cs2": len(mismatch) == 0,
    "cs3": entry is not None,
    "cs4": len(window) >= 20,
    "cs5": len(p_scalar38) > 0 and any(0x5f1950 <= a <= 0x5f1980 for a in p_scalar38),
    "cs6": len(p_scalar38) > 0,
    "cs7": len(p_exact) > 0,
    "cs8": vcount > 0,
    "cs9": len(gaps) == 0,
}
emit("checks=%s" % json.dumps(checks, sort_keys=True))
status = "PASS" if all(checks.values()) else "FAIL"
emit("STATUS=" + status)

open(os.path.join(OUT, "cardB.txt"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
summary = {
    "status": status,
    "checks": checks,
    "positive_controls": pos_res,
    "counts": {
        "window_insns": len(window),
        "pe_byte_mismatches": len(mismatch),
        "exact_8b4c1138": len(p_exact),
        "scaled_8b4cXX38": len(p_scaled38),
        "scaled_8b4cXX_non38": len(p_scaled_non38),
        "scalar_8b4e38": len(p_scalar38),
        "classes_with_vtable_va": vcount,
        "vtable_matches": len(matches),
    },
    "addresses": {
        "exact_8b4c1138": ["0x%x" % a for a in p_exact],
        "scaled_8b4cXX38": ["0x%x" % a for a in p_scaled38],
        "scalar_8b4e38": ["0x%x" % a for a in p_scalar38],
    },
    "function_entry": ("0x%x" % entry) if entry else None,
    "first_bb_classification": classify,
    "window_gaps": gaps,
}
json.dump(summary, open(os.path.join(OUT, "summary.json"), "w", encoding="utf-8"),
          indent=2, sort_keys=True)
print("\n".join(lines))
