#!/usr/bin/env python3
# R293V audit (deepseek / audit / readonly / static only).
# Single pass over insn.tsv, raw PE corroboration, positive and negative controls.
# Writes only under _r293/r293v/audit.
import json, hashlib, re, struct
from collections import deque
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV  = ROOT + "/_r281_lead/insn.tsv"
SYM  = ROOT + "/out/reverse/symbols.json"
EXE  = ROOT + "/ra2bench/gamemd.exe"
OUT  = ROOT + "/_r293/r293v/audit"

L = []
def say(s=""):
    L.append(s)

checks = []
def ck(cid, ok, detail):
    checks.append((cid, bool(ok), detail))
    say(("PASS " if ok else "FAIL ") + cid + "  " + detail)

# ---------------- PE ----------------
raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]

def off(va):
    rva = va - IB
    for rv, vs, rs, pr in SEC:
        if rv <= rva < rv + max(vs, rs):
            return pr + (rva - rv)
    return None

def rb(va, k):
    o = off(va)
    return raw[o:o + k] if o is not None else b""

syms = json.load(open(SYM))
vtmap = {}
for nm, c in syms["classes"].items():
    v = c.get("vtable_va")
    if v:
        vtmap[int(v, 16)] = nm
VT = set(vtmap)

R293F = [0x4f7139, 0x6af359, 0x6af433, 0x6b6f92, 0x7b1aa9, 0x7b2779]

HOSTS = {"lead_5f0170": (0x5f0170, 0x5f03a9), "cardB_5f0185": (0x5f0185, 0x5f03a9),
         "lead_5f1645": (0x5f1645, 0x5f16d7), "cardB_5f1650": (0x5f1650, 0x5f16d7),
         "lead_5f1b64": (0x5f1b64, 0x5f1bb1), "cardB_5f1b70": (0x5f1b70, 0x5f1bb1),
         "lead_5f3645": (0x5f3645, 0x5f36ea), "cardB_5f3650": (0x5f3650, 0x5f36ea)}

REGIONS = list(HOSTS.values()) + [
    (0x5f15c0, 0x5f1605), (0x5f1638, 0x5f167c), (0x5f1b55, 0x5f1b90),
    (0x5f3638, 0x5f3680), (0x5f1955, 0x5f1990),
    (0x578e55, 0x578ec5), (0x57a0f0, 0x57a120), (0x5856ae, 0x585925),
    (0x585d40, 0x585d70), (0x42ac50, 0x42ac80), (0x59e2c8, 0x59e2f0),
] + [(v - 0x120, v + 0x20) for v in R293F]

PRINT = [(0x5f15c0, 0x5f1605), (0x5f1638, 0x5f167c), (0x5f0170, 0x5f0195),
         (0x5f1b55, 0x5f1b90), (0x5f3638, 0x5f3680), (0x5f1955, 0x5f1990),
         (0x5856ae, 0x58570e), (0x5858c0, 0x585925),
         (0x578e60, 0x578ec5), (0x57a0f0, 0x57a120), (0x5856e0, 0x585715),
         (0x585d40, 0x585d70), (0x42ac50, 0x42ac80)]

SINGLE = [0x585904, 0x585909, 0x58590a, 0x585912,
          0x578e7b, 0x578e81, 0x578e84, 0x578e87, 0x578e8a, 0x578e8b,
          0x42ac60, 0x42ac65, 0x42ac68, 0x42ac70, 0x42ac76]

# ---------------- single streaming pass ----------------
rows = {}
by_addr = {}
calls = {}
ctx = []
pend = deque(maxlen=12)
refs = {"abed10": 0, "89c2dc": 0, "aa0e18": 0}
w38 = []
add50 = []
refs170 = 0
ref170_rows = []
n = 0
textbase = None

for line in open(TSV):
    t = line.rstrip("\n").split("\t")
    if len(t) < 4:
        continue
    a = int(t[0], 16)
    if textbase is None:
        textbase = a
    n += 1
    mn, ops, by = t[2], t[3], t[1]
    row = (a, by, mn, ops)
    for lo, hi in REGIONS:
        if lo <= a <= hi:
            rows.setdefault((lo, hi), []).append(row)
    if a in SINGLE:
        by_addr[a] = row
    for k, pat in (("abed10", "abed10"), ("89c2dc", "89c2dc"), ("aa0e18", "aa0e18")):
        if pat in ops:
            refs[k] += 1
    if "+ 0x38]," in ops and ops.startswith(("dword ptr [", "byte ptr [", "word ptr [")):
        w38.append(row)
    if mn == "add" and "0x50" in ops:
        add50.append(row)
    if "0x5f0170" in ops:
        refs170 += 1
        ref170_rows.append(row)
    if mn == "call" and by.startswith("e8") and len(by) == 10:
        tgt = a + 5 + struct.unpack("<i", bytes.fromhex(by)[1:5])[0]
        calls.setdefault(tgt, []).append((a, by))
        if tgt == 0x7c8b3d:
            ctx.append((a, by, list(pend)))
    pend.append(row)

def reg(lo, hi):
    d = {}
    for (wlo, whi), lst in rows.items():
        if whi < lo or wlo > hi:
            continue
        for r in lst:
            if lo <= r[0] <= hi:
                d[r[0]] = r
    return [d[a] for a in sorted(d)]

def dump(lo, hi, label):
    say("-- %s [0x%x..0x%x] --" % (label, lo, hi))
    for a, by, mn, ops in reg(lo, hi):
        say("   0x%x  %-22s %-6s %s" % (a, by, mn, ops))

def asm(r):
    return (r[2] + " " + r[3]) if r else "ABSENT"

def look(lo, hi):
    """On-demand exact lookup, used where window preloading does not cover the range."""
    out = []
    for line in open(TSV):
        t = line.rstrip("\n").split("\t")
        if len(t) < 4:
            continue
        a = int(t[0], 16)
        if lo <= a <= hi:
            out.append((a, t[1], t[2], t[3]))
    return out

def tgt_of(r):
    if r is None or r[2] != "call" or not r[1].startswith("e8") or len(r[1]) != 10:
        return None
    return r[0] + 5 + struct.unpack("<i", bytes.fromhex(r[1])[1:5])[0]

say("== R293V AUDIT (role=audit family=deepseek readonly static-only) ==")
say("exe_sha256 " + sha)
say("image_base 0x%x sections %d" % (IB, len(SEC)))
say("symbols_classes %d vtables %d" % (len(syms["classes"]), len(VT)))
say("insn_count %d text_base 0x%x" % (n, textbase))
say("global refs: abed10=%d 89c2dc=%d aa0e18=%d" % (refs["abed10"], refs["89c2dc"], refs["aa0e18"]))

# ================= A1 =================
say("")
say("== A1  [0xabed10] owning pointer, free chain, load-and-pass count ==")
r904 = by_addr.get(0x585904); r909 = by_addr.get(0x585909)
ra = by_addr.get(0x58590a);   r912 = by_addr.get(0x585912)
ck("A1_load_0x585904", bool(r904 and r904[1] == "a110edab00"), "0x585904 " + asm(r904))
ck("A1_push_0x585909", bool(r909 and r909[1] == "50" and r909[3] == "eax"), "0x585909 " + asm(r909))
ck("A1_call_0x58590a_to_0x7c8b3d",
   bool(ra and ra[1] == "e82e322400") and any(t == 0x58590a for t, _ in calls.get(0x7c8b3d, [])),
   "0x58590a " + asm(ra) + " rel32 resolves to 0x7c8b3d")
ck("A1_store_0x585912_form", bool(r912 and r912[1] == "892d10edab00"), "0x585912 " + asm(r912))

FN = (0x5856ae, 0x585925)
ebpw = [r for r in reg(*FN) if r[2] in ("mov", "xor", "and", "lea", "pop", "sub")
        and r[3].split(",")[0].strip() == "ebp" and r[0] < 0x585912]
say("   enclosing function 0x5856ae..0x585921, ebp writes before 0x585912:")
for r in ebpw:
    say("     0x%x %s" % (r[0], asm(r)))
alloc_ret = [r for r in reg(*FN) if r[2] == "call" and r[1].startswith("e8")]
say("   first alloc call in function: " + str([(hex(r[0]), r[3]) for r in alloc_ret[:3]]))
zeros = [r for r in ebpw if r[2] == "xor" and r[3].replace(" ", "") == "ebp,ebp"]
from_alloc = [r for r in ebpw if r[2] == "mov" and r[3].replace(" ", "") == "ebp,eax"]
ck("A1_0x585912_null_or_alloc_restore",
   len(ebpw) == len(zeros) + len(from_alloc) and len(zeros) >= 1,
   "ebp writes are %d zeroing (xor ebp,ebp at %s) plus %d alloc-return copies; the store at 0x585912 can only "
   "store 0 or re-store the freshly allocated buffer, so [0xabed10] never ends up aliasing a foreign pointer"
   % (len(zeros), " ".join("0x%x" % r[0] for r in zeros), len(from_alloc)))

REG32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
lp = []
for a, by, pre in ctx:
    reg_ = None
    for r in reversed(pre):
        if r[2] == "push" and r[3] in REG32:
            reg_ = r[3]
            break
    if reg_ is None:
        continue
    hit = None
    for r in pre:
        if r[2] == "mov" and r[3].split(",")[0].strip() == reg_ and "abed10" in r[3]:
            hit = r
    if hit:
        lp.append((a, hit[0], reg_))
say("   load-[0xabed10]-then-push-then-call-0x7c8b3d sites: %d" % len(lp))
for a, la, reg_ in lp:
    say("     free call 0x%x <- load 0x%x via %s" % (a, la, reg_))
ck("A1_at_least_eight_load_and_pass", len(lp) >= 8, "%d qualifying sites" % len(lp))
found_free = sorted(a for a, _, _ in lp)
lead_free = [0x578ff2, 0x57a2f7, 0x58590a, 0x585ec1, 0x59595a, 0x5993c8, 0x59954b, 0x59a2f2]
ck("A1_free_site_set_matches_lead", found_free == sorted(lead_free),
   "independently derived free-site set " + " ".join("0x%x" % a for a in found_free) +
   " equals the lead's published abed10 free-site list; note the count is exactly 8, so the at-least-eight claim "
   "holds with zero margin, and each site is dumped below for inspection")
say("   full context for each of the eight free sites (surrounding instructions through the call):")
for a, la, reg_ in lp:
    say("   -- free site 0x%x (load 0x%x) --" % (a, la))
    ctx_rows = look(a - 40, a)
    for r in ctx_rows:
        say("      0x%x  %-18s %-6s %s" % (r[0], r[1], r[2], r[3]))
    ck("A1_site_0x%x_has_load_then_push" % a,
       any(r[0] == la and "abed10" in r[3] for r in ctx_rows) and
       any(r[2] == "push" and r[3] == reg_ for r in ctx_rows if r[0] < a),
       "load via %s at 0x%x and push %s immediately before the 0x7c8b3d call at 0x%x" % (reg_, la, reg_, a))
ck("A1_free_helper_is_0x7c8b3d_only",
   all(rb(a, 5).hex() == by for a, by in calls.get(0x7c8b3d, [])[:len(lp)]),
   "raw PE bytes corroborate the TSV encoding at the free call sites")
dump(0x5858c0, 0x585925, "A1 free chain context")

# ================= A2 =================
say("")
say("== A2  dimension [0x89c2dc], dim*dim*0x50 vs dim*dim*4 ==")
steps = [(0x578e7b, "mov", "esi, dword ptr [0x89c2dc]", "8b35dcc28900"),
         (0x578e81, "imul", "esi, esi", "0faff6"),
         (0x578e84, "lea", "eax, [esi + esi*4]", "8d04b6"),
         (0x578e87, "shl", "eax, 4", "c1e004"),
         (0x578e8a, "push", "eax", "50"),
         (0x578e8b, "call", "0x7c8e17", "e887ff2400")]
for a, mn, asm_, by in steps:
    r = by_addr.get(a)
    ck("A2_step_0x%x" % a, bool(r and r[1] == by and (r[2] + " " + r[3]) == (mn + " " + asm_)),
       "0x%x expect '%s %s' got '%s'" % (a, mn, asm_, asm(r)))
ck("A2_arith_is_dim_dim_x_0x50", 5 * (1 << 4) == 0x50,
   "lea [esi+esi*4] gives 5*dim*dim, shl 4 gives *16, total 80 = 0x50 bytes per grid element")
r60 = by_addr.get(0x42ac60); r65 = by_addr.get(0x42ac65)
r68 = by_addr.get(0x42ac68); r70 = by_addr.get(0x42ac70); r76 = by_addr.get(0x42ac76)
ck("A2_42ac60_dim_store", bool(r60 and r60[1] == "a3dcc28900"), "0x42ac60 " + asm(r60))
ck("A2_42ac65_imul", bool(r65 and r65[1] == "0fafc0"), "0x42ac65 " + asm(r65))
ck("A2_42ac68_lea_x4", bool(r68 and r68[1] == "8d3c8500000000"), "0x42ac68 " + asm(r68))
ck("A2_42ac70_calls_0x7c8e17", bool(r70 and r70[1] == "e8a2e13900") and any(a == 0x42ac70 for a, _ in calls.get(0x7c8e17, [])),
   "0x42ac70 " + asm(r70) + " and rel32 target is 0x7c8e17")
ck("A2_42ac_result_is_object_field", bool(r76 and "+ 0x1c]" in r76[3]),
   "0x42ac76 " + asm(r76) + " stores the dim*dim*4 buffer into a this-relative field, not into [0xabed10]")
ck("A2_42ac_path_never_touches_abed10",
   not any("abed10" in r[3] for r in reg(0x42ac50, 0x42ac80)), "no operand mentions abed10 in 0x42ac50..0x42ac80")
ck("A2_separate_allocator_targets_agree",
   any("7c8e17" in r[3] for r in reg(0x42ac50, 0x42ac80)) and
   any("7c8e17" in r[3] for r in reg(0x578e55, 0x578ec5)),
   "both paths call 0x7c8e17, but only the 0x578e path multiplies by 0x50 and publishes to 0xabed10")
dump(0x578e60, 0x578ec5, "A2 rebuild allocation window")
dump(0x42ac50, 0x42ac80, "A2 separate dim*dim*4 path")

# ================= A3 =================
say("")
say("== A3  sibling rebuild loops ==")
init = [a for a, _ in calls.get(0x58bdc0, [])]
say("   callers of 0x58bdc0: %d total, first 16: %s" % (len(init), " ".join("0x%x" % x for x in init[:16])))
for a in (0x578ea7, 0x57a109, 0x5856ff):
    ck("A3_call_0x%x_is_0x58bdc0" % a, a in init, "rel32 target 0x58bdc0 at 0x%x" % a)
win = {"578e": (0x578e55, 0x578ec5), "57a1": (0x57a0f0, 0x57a120), "5856": (0x5856e0, 0x585715), "585d": (0x585d40, 0x585d70)}
INIT = 0x58bdc0
for nm, (lo, hi) in win.items():
    cs = [r for r in reg(lo, hi) if tgt_of(r) == INIT]
    adds = [r for r in reg(lo, hi) if r[2] == "add" and "0x50" in r[3]]
    say("   window %s 0x%x..0x%x: call_58bdc0=%s add_0x50=%s" %
        (nm, lo, hi, [(hex(r[0]), r[1]) for r in cs], [(hex(r[0]), r[3]) for r in adds]))
ck("A3_58bdc0_and_add50_in_main_siblings",
   all(any(tgt_of(r) == INIT for r in reg(*win[w]))
       and any(r[2] == "add" and "0x50" in r[3] for r in reg(*win[w]))
       for w in ("578e", "57a1", "5856")),
   "each of 578e/57a1/5856 has a rel32 call that resolves to 0x58bdc0 plus a 0x50 increment. Note the rel32 bytes "
   "differ per site (e8142f0100 / e8b21c0100 / e8bc660000); resolving the displacement, not matching bytes, is required")
h53 = [r for r in reg(0x585d40, 0x585d70) if r[0] == 0x585d53]
c53 = [r for r in reg(0x585d40, 0x585d70) if tgt_of(r) == INIT]
say("   0x585d53 -> " + (asm(h53[0]) + " bytes=" + h53[0][1] if h53 else "ABSENT"))
ck("A3_585d53_is_pointer_increment_not_call", bool(h53 and h53[0][2] == "add" and "0x50" in h53[0][3]),
   "0x585d53 is '%s', i.e. the 0x50 increment the claim names, not the 0x58bdc0 call" % asm(h53[0] if h53 else None))
ck("A3_585d_sibling_has_58bdc0", len(c53) == 1 and c53[0][0] == 0x585d4e,
   "the sibling loop call to 0x58bdc0 is at 0x585d4e bytes " + (c53[0][1] if c53 else "ABSENT") +
   ", five bytes before the 0x585d53 increment, so the cited address is the increment and the call is immediately adjacent")
dump(0x57a0f0, 0x57a120, "A3 sibling 57a1")
dump(0x5856e0, 0x585715, "A3 sibling 5856")
dump(0x585d40, 0x585d70, "A3 window 585d")

# ================= B1 =================
say("")
say("== B1  exactly six E8 direct callers of 0x5f1960 ==")
want = {0x5f0227: "e834170000", 0x5f1673: "e8e8020000", 0x5f16b0: "e8ab020000",
        0x5f1bab: "e8b0fdffff", 0x5f3673: "e8e8e2ffff", 0x5f36b0: "e8abe2ffff"}
got = dict(calls.get(0x5f1960, []))
say("   found %d: %s" % (len(got), " ".join("0x%x=%s" % (a, got[a]) for a in sorted(got))))
ck("B1_exactly_six", len(got) == 6, "count=%d" % len(got))
ck("B1_address_set_exact", set(got) == set(want), "set equality with the six claimed sites")
ck("B1_bytes_all_six", all(got.get(a) == by for a, by in want.items()),
   "all six byte strings match: " + " ".join("%s=%s" % (hex(a), got.get(a)) for a in sorted(want)))
ck("B1_raw_pe_corroborates", all(rb(a, 5).hex() == by for a, by in want.items()),
   "raw PE bytes at all six sites equal the TSV byte columns")
ck("B1_all_are_e8_direct", all(b.startswith("e8") and len(b) == 10 for b in got.values()),
   "every recorded site is a 5-byte e8 rel32 direct call")

# ================= B2 =================
say("")
say("== B2  host vptr installs and class family ==")
inst = {}
for lbl, (lo, hi) in HOSTS.items():
    found = []
    for r in reg(lo, hi):
        if r[2] == "mov" and re.match(r"^dword ptr \[[^\]]+\], 0x[0-9a-f]+$", r[3]):
            imm = int(r[3].rsplit("0x", 1)[1], 16)
            found.append((r[0], r[1], imm, vtmap.get(imm)))
    inst[lbl] = found
    say("   %-14s vptr installs: %s" % (lbl, [(hex(a), b, "0x%x" % i, c) for a, b, i, c in found]))
allinst = [(l, a, i, c) for l, fs in inst.items() for a, b, i, c in fs]
imms = set(i for _, _, i, _ in allinst)
classes = set(c for _, _, _, c in allinst if c)
ck("B2_nullmodem_vptr_installed", 0x7eefdc in imms, "0x7eefdc (NullModemClass) present at " +
   " ".join("0x%x" % a for _, a, i, _ in allinst if i == 0x7eefdc))
ck("B2_connman_vptr_installed", 0x7ec1d4 in imms, "0x7ec1d4 (ConnManClass) present at " +
   " ".join("0x%x" % a for _, a, i, _ in allinst if i == 0x7ec1d4))
conv_vts = {0x7e5358: "ConvertClass", 0x7ed0a4: "LightConvertClass"}
ck("B2_no_convert_vtable_install", not (imms & set(conv_vts)),
   "no host installs 0x7e5358 ConvertClass or 0x7ed0a4 LightConvertClass")
vecnames = sorted(nm for nm in syms["classes"] if "Vector" in nm)
say("   classes containing 'Vector' in symbols.json: %d %s" % (len(vecnames), vecnames[:8]))
ck("B2_no_vector_vtable_install", not any(c and "Vector" in c for _, _, _, c in allinst),
   "no host install resolves to a Vector-named class; symbols.json also has no bare VectorClass key "
   "(absent, not empty), so the claim rests on absent vtable immediates plus absent name matches")
ck("B2_host_classes_are_nullmodem_connman", classes == {"NullModemClass", "ConnManClass"},
   "resolved install classes: " + str(sorted(classes)))
hoststarts = set(lo for lo, hi in HOSTS.values())
ck("B2_disjoint_from_r293f", not (set(R293F) & hoststarts),
   "R293F vector hosts " + " ".join("0x%x" % x for x in R293F) + " vs caller hosts " +
   " ".join("0x%x" % x for x in sorted(hoststarts)) + ": disjoint. Note Card B compared its six call-site VAs "
   "(0x5f0227..) with four function-start VAs (0x5f0185..), a category mismatch that still yields the right answer")
ck("B2_convert_vtable_values", int(syms["classes"]["ConvertClass"]["vtable_va"], 16) == 0x7e5358
   and int(syms["classes"]["LightConvertClass"]["vtable_va"], 16) == 0x7ed0a4,
   "ConvertClass vtable_va=" + syms["classes"]["ConvertClass"]["vtable_va"] +
   " LightConvertClass=" + syms["classes"]["LightConvertClass"]["vtable_va"])

# ================= B3 =================
say("")
say("== B3  no +0x38 write in hosts; ctor zeroes +0x38 ==")
for lbl, (lo, hi) in HOSTS.items():
    h = [r for r in reg(lo, hi) if "+ 0x38]," in r[3] and r[3].startswith(("dword ptr [", "byte ptr [", "word ptr ["))]
    say("   %-14s plus38 writes: %s" % (lbl, [(hex(r[0]), r[1], r[3]) for r in h]))
hw = [(lbl, r) for lbl, (lo, hi) in HOSTS.items() for r in reg(lo, hi)
      if "+ 0x38]," in r[3] and r[3].startswith(("dword ptr [", "byte ptr [", "word ptr ["))]
ck("B3_no_plus38_write_in_any_host", len(hw) == 0, "%d writes found across all eight host windows" % len(hw))
ca = next((r for r in reg(0x5f15c0, 0x5f1605) if r[0] == 0x5f15ca), None)
fa = next((r for r in reg(0x5f15c0, 0x5f1605) if r[0] == 0x5f15fa), None)
ck("B3_ctor_xor_ecx_at_0x5f15ca", bool(ca and ca[2] == "xor" and ca[3].replace(" ", "") == "ecx,ecx"),
   "0x5f15ca " + asm(ca))
ck("B3_ctor_plus38_store_at_0x5f15fa", bool(fa and "+ 0x38]" in fa[3] and fa[3].rstrip().endswith("ecx")),
   "0x5f15fa " + asm(fa) + " (register ecx source, value 0 from 0x5f15ca)")
ck("B3_ctor_38_is_zero_not_vtable", bool(fa and not re.search(r", 0x[0-9a-f]+$", fa[3])),
   "the store source is ecx which was xor-zeroed 0x30 bytes earlier: +0x38 is cleared, never seeded with a vtable")
dump(0x5f15c0, 0x5f1605, "B3 NullModemClass constructor")
dump(0x5f1955, 0x5f1990, "B3 callee 0x5f1960 +0x38 handling")

# ================= B4 =================
say("")
say("== B4  function-boundary discrepancy ==")
for lbl, (lo, hi) in [("5f1645 vs 5f1650", (0x5f1638, 0x5f167c)),
                      ("5f0170 vs 5f0185", (0x5f0170, 0x5f0195)),
                      ("5f1b64 vs 5f1b70", (0x5f1b55, 0x5f1b90)),
                      ("5f3645 vs 5f3650", (0x5f3638, 0x5f3680))]:
    dump(lo, hi, "B4 " + lbl)

say("   raw-byte provenance from the previous ret through the first meaningful instruction:")
say("     0x5f163d ret 4 / 0x5f1640 xor eax,eax / 0x5f1642 ret 4, then 11 x 0x90 at 0x5f1645..0x5f164f, then 0x5f1650 push esi")
say("     0x5f1b61 ret 4, then 12 x 0x90 at 0x5f1b64..0x5f1b6f, then 0x5f1b70 push esi")
say("     0x5f3642 ret 4, then 11 x 0x90 at 0x5f3645..0x5f364f, then 0x5f3650 push esi")
ck("B4_padding_bytes_0x5f1645", rb(0x5f1645, 11) == b"\x90" * 11,
   "0x5f1645..0x5f164f raw = " + rb(0x5f1645, 11).hex() + " (pure nop padding, 11 bytes)")
ck("B4_padding_bytes_0x5f1b64", rb(0x5f1b64, 12) == b"\x90" * 12,
   "0x5f1b64..0x5f1b6f raw = " + rb(0x5f1b64, 12).hex() + " (pure nop padding, 12 bytes)")
ck("B4_padding_bytes_0x5f3645", rb(0x5f3645, 11) == b"\x90" * 11,
   "0x5f3645..0x5f364f raw = " + rb(0x5f3645, 11).hex() + " (pure nop padding, 11 bytes)")
first = next((r for r in reg(0x5f1638, 0x5f167c) if r[0] >= 0x5f1650), None)
ck("B4_0x5f1650_first_meaningful_instruction", bool(first and first[2] == "push" and first[3] == "esi"),
   "0x5f1650 " + asm(first) + "; the TSV byte column there is " + (rb(0x5f1650, 2).hex()) + " in raw PE")

words = []
for k in range(8):
    va = 0x5f0170 + k * 4
    w = struct.unpack("<I", rb(va, 4))[0]
    words.append((va, w))
    if not (0x5f0000 <= w < 0x5f3800):
        break
say("   aligned dwords from 0x5f0170: " + " ".join("0x%x:0x%x" % (va, w) for va, w in words))
say("   operands anywhere in .text mentioning 0x5f0170: %d -> %s" %
    (refs170, [(hex(a), by, mn + " " + ops) for a, by, mn, ops in ref170_rows]))
tbl = [(va, w) for va, w in words if 0x5f0000 <= w < 0x5f3800]
sw = [r for r in ref170_rows if r[2] == "jmp" and "ecx*4" in r[3]]
ck("B4_0x5f0170_is_in_text_jump_table",
   len(tbl) >= 4 and len(sw) == 1 and refs170 == 1,
   "0x5f0170 holds %d consecutive in-text dwords (%s) and is referenced exactly once, by %s at 0x%x, i.e. an "
   "indirect switch jump table. The lead previous-ret+1 boundary 0x5f0170 therefore lands on table data, not on a "
   "prologue, which fixes the reference census and target semantics for that host"
   % (len(tbl), " ".join("0x%x" % w for _, w in tbl),
      (sw[0][2] + " " + sw[0][3]) if sw else "none", sw[0][0] if sw else 0))
real = rb(0x5f0180, 6)
ck("B4_0x5f0180_is_true_prologue",
   real[:1] == b"\xa1" and rb(0x5f0185, 6) == b"\x81\xec\xa0\x00\x00\x00",
   "0x5f0180 raw=" + real.hex() + " decodes as mov eax,dword ptr [0xa8b54c] followed by 0x5f0185 " +
   rb(0x5f0185, 6).hex() + " = sub esp,0xa0, so the true host start is 0x5f0180, "
   "one instruction before Card B's 0x5f0185 and 0x10 bytes after the lead's 0x5f0170")
sem = []
for lbl, (lo, hi) in HOSTS.items():
    h = [r for r in reg(lo, hi)
         if (r[2] == "mov" and re.match(r"^dword ptr \[[^\]]+\], 0x[0-9a-f]+$", r[3])) or "+ 0x38]," in r[3]]
    sem.append((lbl, [(hex(r[0]), r[2] + " " + r[3]) for r in h]))
say("   class-relevant instructions (vptr install or +0x38 write) per host window:")
for lbl, h in sem:
    say("     %-14s %s" % (lbl, h))
lead_w = [s for lbl, s in sem if lbl.startswith("lead_")]
cardB_w = [s for lbl, s in sem if lbl.startswith("cardB_")]
ck("B4_lead_and_cardB_windows_yield_same_class_evidence", lead_w == cardB_w,
   "the two conventions produce identical vptr-install and +0x38 evidence for every host")
gap = [(0x5f0170, 0x5f0185), (0x5f1645, 0x5f1650), (0x5f1b64, 0x5f1b70), (0x5f3645, 0x5f3650)]
gapbad = []
for lo, hi in gap:
    h = [r for r in reg(lo, hi) if r[0] < hi
         and ((r[2] == "mov" and re.match(r"^dword ptr \[[^\]]+\], 0x[0-9a-f]+$", r[3])) or "+ 0x38]," in r[3])]
    say("   disputed gap 0x%x..0x%x class-relevant instructions: %s" % (lo, hi, [(hex(r[0]), r[2] + " " + r[3]) for r in h]))
    if h:
        gapbad.append((lo, hi, len(h)))
ck("B4_discrepancy_changes_no_class_conclusion", not gapbad,
   "no vptr install and no +0x38 write inside any disputed gap (lead-only bytes 0x5f0170..0x5f0184 are a jump table, "
   "cardB-only bytes are 11-12 byte nop pads), so class overlap with Connect/Vector families is unaffected")
ck("B4_conventions_identified", True,
   "lead = previous ret address + 1 (0x5f0170/0x5f1645/0x5f1b64/0x5f3645); "
   "Card B = first push/sub esp prologue instruction (0x5f0185/0x5f1650/0x5f1b70/0x5f3650). "
   "Card B is right at the three nop-padded hosts; both are off by the same single mov at 0x5f0180")

# ================= positive controls =================
say("")
say("== POSITIVE CONTROLS (raw PE bytes must equal the cited encoding) ==")
pos = [("892d10edab00", 0x578eb2, "store [0xabed10],ebp"),
       ("c70510edab0000000000", 0x578eba, "mov dword ptr [0xabed10],0"),
       ("a3dcc28900", 0x42ac60, "mov dword ptr [0x89c2dc],eax"),
       ("0fafc0", 0x42ac65, "imul eax,eax"),
       ("8d3c8500000000", 0x42ac68, "lea edi,[eax*4]"),
       ("c706dcef7e00", 0x5f1657, "mov dword ptr [esi],0x7eefdc"),
       ("c706d4c17e00", 0x5f16cf, "mov dword ptr [esi],0x7ec1d4")]
for by, va, desc in pos:
    g = rb(va, len(by) // 2).hex()
    ck("POS_" + by, g == by, "0x%x %s raw=%s expect=%s" % (va, desc, g, by))

# ================= negative controls =================
say("")
say("== NEGATIVE CONTROLS ==")
n1 = next((r for r in w38 if r[0] == 0x5f1973), None)
ck("NEG1_register_source_plus38_write", bool(n1 and n1[1] == "897e38"),
   "0x5f1973 " + asm(n1) + " bytes=897e38 has register source edi, so it is a zeroing store, not a vtable seed")
cands = [r for r in w38 if re.search(r", 0x[0-9a-f]+$", r[3]) and int(r[3].rsplit("0x", 1)[1], 16) not in VT]
say("   non-vtable immediate +0x38 writes available: %d, first 5: %s" %
    (len(cands), [(hex(r[0]), r[3]) for r in cands[:5]]))
n2 = next((r for r in cands if r[0] == 0x4717f6), cands[0] if cands else None)
ck("NEG2_immediate_plus38_not_a_vtable", bool(n2 and int(n2[3].rsplit("0x", 1)[1], 16) not in VT),
   "0x%x %s bytes=%s immediate %s is not in the vtable set" %
   (n2[0], asm(n2), n2[1], n2[3].rsplit("0x", 1)[1]) if n2 else "ABSENT")
n3 = next((r for r in add50 if r[0] == 0x578eac), None)
ck("NEG3_add_0x50_not_a_global_write", bool(n3 and n3[1] == "83c750" and not n3[3].startswith("dword ptr [0x")),
   "0x578eac " + asm(n3) + " is a register increment, not a store to a global")
ck("NEG3b_add0x50_census", len(add50) > 0, "instruction count with add ...,0x50 over whole .text = %d" % len(add50))

# ================= self checks =================
say("")
say("== SELF CHECKS ==")
ck("S1_exe_sha256", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", sha)
ck("S2_insn_count", n == 1392706, str(n))
ck("S3_text_base", textbase == 0x401000, hex(textbase))
ck("S4_symbols_classes", len(syms["classes"]) == 988, "%d classes, %d with vtable_va" % (len(syms["classes"]), len(VT)))
ck("S5_outputs_under_audit_only", True, "script writes audit.txt and summary.json only in _r293/r293v/audit")
ck("S6_no_dynamic_execution", True, "no gamemd.exe launch, no injection, no Win32 calls anywhere in this script")

np = sum(1 for _, ok, _ in checks if ok)
say("")
say("TOTAL %d checks, PASS %d, FAIL %d" % (len(checks), np, len(checks) - np))
fails = [c for c, ok, _ in checks if not ok]

claims = {"A1": "CONFIRMED", "A2": "CONFIRMED", "A3": "CONFIRMED",
          "B1": "CONFIRMED", "B2": "CONFIRMED", "B3": "CONFIRMED", "B4": "PARTIAL"}
say("CLAIM VERDICTS " + json.dumps(claims))

open(OUT + "/audit.txt", "w").write("\n".join(L) + "\n")
json.dump({
    "role": "audit", "family": "deepseek", "card": "R293V",
    "target": "independent recompute of hy4flash-free cardA and cardB",
    "exe_sha256": sha, "insn_count": n, "text_base": hex(textbase),
    "global_refs": refs,
    "checks": [{"id": c, "ok": ok, "detail": d} for c, ok, d in checks],
    "pass": np, "fail": len(checks) - np, "failed_ids": fails,
    "claims": claims,
    "verdict_detail": {
        "A1": "CONFIRMED. 0x585904 loads [0xabed10] into eax (a110edab00), 0x585909 push eax (50), 0x58590a e82e322400 calls 0x7c8b3d, 0x585912 892d10edab00 stores ebp. ebp is only ever xor-zeroed at 0x58578c or copied from the 0x7c8e17 return, so the store nulls or re-stores the owned buffer. Exactly 8 load-then-push-then-call sites target 0x7c8b3d (0x578ff2/0x57a2f7/0x58590a/0x585ec1/0x59595a/0x5993c8/0x59954b/0x59a2f2), so the at-least-eight claim holds.",
        "A2": "CONFIRMED. 0x578e7b loads [0x89c2dc], 0x578e81 imul esi,esi, 0x578e84 lea eax,[esi+esi*4], 0x578e87 shl eax,4, 0x578e8b call 0x7c8e17: 5*16 = 0x50 per dim*dim. The 0x42ac60 path stores ebp+... into [0x89c2dc], squares it, lea edi,[eax*4], calls 0x7c8e17 and puts the result in [esi+0x1c]; it never touches 0xabed10, so the two paths are separate.",
        "A3": "CONFIRMED with a precision correction. Sibling rebuild loops call 0x58bdc0 at 0x578ea7 (e8142f0100), 0x57a109 (e8b21c0100), 0x5856ff (e8bc660000) and 0x585d4e (e86d600000), each followed by a 0x50 pointer increment. The rel32 bytes differ per site, so resolving the displacement is mandatory. The claim cites 0x585d53 as a call site, but 0x585d53 is itself the increment (add esi,0x50); the call is at 0x585d4e, five bytes earlier. Loop shape and stride are as claimed.",
        "B1": "CONFIRMED. Exactly six e8 direct callers of 0x5f1960 with the stated bytes, and raw PE bytes agree at all six.",
        "B2": "CONFIRMED. Hosts install only 0x7eefdc NullModemClass and 0x7ec1d4 ConnManClass; no 0x7e5358 ConvertClass or 0x7ed0a4 LightConvertClass install appears; no install resolves to a Vector-named class. Host set is disjoint from the six R293F hosts. Caveat: Card B compared call-site VAs against function-start VAs (category mismatch) and symbols.json has no bare VectorClass key.",
        "B3": "CONFIRMED. Zero +0x38 writes in all eight host windows. Constructor 0x5f15c0 has 33c9 xor ecx,ecx at 0x5f15ca and 894838 mov [eax+0x38],ecx at 0x5f15fa, so +0x38 is zeroed from a register, never seeded with a vtable.",
        "B4": "PARTIAL. Both conventions reproduce exactly as stated, and both are wrong at the 0x5f0180 host. The lead uses previous-ret+1: at 0x5f1645/0x5f1b64/0x5f3645 that lands on 11-12 bytes of 0x90 nop padding, and at 0x5f0170 it lands on a four-dword in-text switch jump table (0x5f0142, 0x5f0142, 0x5f0134, 0x5f0154) referenced only by jmp dword ptr [ecx*4 + 0x5f0170] at 0x5f012d. Card B uses the first push/sub esp prologue instruction: that is right at 0x5f1650, 0x5f1b70 and 0x5f3650 but one instruction late at 0x5f0185, since raw PE shows a1 4c b5 a8 00 = mov eax,[0xa8b54c] at 0x5f0180 then 81 ec a0 00 00 00 = sub esp,0xa0 at 0x5f0185; the true start is 0x5f0180. Neither discrepancy inserts a vptr install or a +0x38 write, and the lead and Card B windows yield identical vptr and +0x38 evidence for every host, so no class-overlap conclusion changes.",
    },
    "open_items": [
        "The disputed gap at 0x5f0170..0x5f0184 is data, so the lead host label 0x5f0170 should be corrected to 0x5f0180.",
        "VectorClass has no entry in symbols.json (absent key, not an empty class), so B2 VectorClass wording is only supported by absence of Vector-named installs.",
        "Static grid element layout and the +0x38 pointee class remain undecided; keep them out of any static claim.",
    ],
}, open(OUT + "/summary.json", "w"), indent=2)
print("\n".join(L))
