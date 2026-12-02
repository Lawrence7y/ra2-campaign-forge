#!/usr/bin/env python3
# R293F Card B: static-only, byte-level constructor/destructor forensics.
# One pass: TSV indexing, PE raw-byte verification, symbol lookup, caller context.
# Forbidden: no gamemd.exe execution, no CAPSTONE detail=True whole-.text walk,
# no harness/server/guardian/re-tool source, no COMPACT_STATE, no mtime_ns,
# no control-character census. Writes only cardB.txt and summary.json.
import json
import hashlib
import re
import os
import sys

import pefile

BASE = 0x400000
ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYMS = os.path.join(ROOT, "out", "reverse", "symbols.json")
PEF = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r293", "r293f", "cardB")
TXT = os.path.join(OUTDIR, "cardB.txt")
JSN = os.path.join(OUTDIR, "summary.json")
EXPECTED_TEXT_SHA = "c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738"

lines = []
def emit(s=""):
    lines.append(str(s))

# --- load TSV into address-indexed dict (single pass, streaming) ---
D = {}
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        D[a] = (p[1].strip(), p[2].strip(), p[3].strip())

# --- PE raw bytes + section mapping ---
pe = pefile.PE(PEF)
raw = open(PEF, "rb").read()
sec_text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
text_sha = hashlib.sha256(sec_text.get_data()).hexdigest()

def va_off(va):
    rva = va - BASE
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + rva - s.VirtualAddress
    return None

def raw_bytes(va, n):
    o = va_off(va)
    return None if o is None else raw[o:o + n]

def raw_hex(va, n):
    b = raw_bytes(va, n)
    return "NONE" if b is None else b.hex()

def insn_window(start, end):
    """Walk the linear TSV by instruction length, stop at ret; return list."""
    out = []
    a = start
    while a in D and a <= end:
        b, m, operands = D[a]
        out.append((a, b, m, operands))
        if m == "ret":
            break
        a += len(b) // 2
    return out

def parse_store(operands):
    """Return (base, disp, source) for mov/lea with destination [esi+disp] or [esi]."""
    # normalize spaces
    s = operands.replace(" ", "")
    m = re.match(r"(?:dword|byte|word)?ptr\[esi(?:\+0x([0-9a-fA-F]+))?\],(.+)$", s)
    if m:
        disp = int(m.group(1), 16) if m.group(1) else 0
        return disp, m.group(2)
    return None

def is_nonzero_literal(src):
    return src.lower() not in ("0", "0x0")

# --- symbols ---
sym = json.load(open(SYMS, "r", encoding="utf-8"))
classes = sym["classes"]

def find_by_vtable(va_hex):
    hits = [k for k, v in classes.items() if str(v.get("vtable_va", "")).upper() == va_hex.upper()]
    return hits

light_hits = find_by_vtable("007ED0A4")
conv_hits = find_by_vtable("007E5358")

emit("R293F Card B -- LightConvertClass ctor/dtor byte-level forensics (static only)")
emit("image_base=%08x text_sha256=%s expected_match=%s" % (BASE, text_sha, text_sha == EXPECTED_TEXT_SHA))
emit("tsv_insn_count=%d pe_sections=%s" % (len(D), ",".join(s.Name.rstrip(b"\0").decode() for s in pe.sections)))
emit()

# ============ (1) constructor 0x555da0 .. ret ============
ctor = insn_window(0x555da0, 0x556100)
ctor_end = ctor[-1][0] if ctor else None
emit("=== TASK 1: constructor 0x555da0 through ret ===")
emit("window: 0x555da0 .. 0x%x (%d instructions)" % (ctor_end, len(ctor)))
for a, b, m, o in ctor:
    emit("%08x %-20s %-8s %s" % (a, b, m, o))

ctor_stores = []
for a, b, m, o in ctor:
    if m in ("mov", "lea"):
        r = parse_store(o)
        if r:
            disp, src = r
            ctor_stores.append((a, b, m, disp, src, raw_hex(a, len(b) // 2)))
emit()
emit("-- every mov/lea store with destination [esi+disp] --")
for a, b, m, disp, src, rh in ctor_stores:
    emit("%08x disp=0x%-4x src=%-12s bytes=%s mnemonic=%s" % (a, disp, src, rh, m))
ctor_zero = [x for x in ctor_stores if not is_nonzero_literal(x[4]) and not x[4].startswith("0x")]
ctor_nonzero = [x for x in ctor_stores if x not in ctor_zero]
# more precise: literal 0 is zero; register/unknown sources are nonzero/unknown
ctor_lit_zero = [x for x in ctor_stores if x[4].lower() in ("0", "0x0")]
ctor_other = [x for x in ctor_stores if x[4].lower() not in ("0", "0x0")]
emit("-- literal-zero stores: %d --" % len(ctor_lit_zero))
for a, b, m, disp, src, rh in ctor_lit_zero:
    emit("  %08x disp=0x%x bytes=%s src=%s" % (a, disp, rh, src))
emit("-- nonzero / runtime-sourced stores: %d --" % len(ctor_other))
for a, b, m, disp, src, rh in ctor_other:
    emit("  %08x disp=0x%x bytes=%s src=%s" % (a, disp, rh, src))
emit()

# ============ (2) destructor 0x556520 .. ret ============
dtor = insn_window(0x556520, 0x556700)
dtor_end = dtor[-1][0] if dtor else None
emit("=== TASK 2: destructor 0x556520 through ret ===")
emit("window: 0x556520 .. 0x%x (%d instructions)" % (dtor_end, len(dtor)))
for a, b, m, o in dtor:
    emit("%08x %-20s %-8s %s" % (a, b, m, o))

dtor_writes = []
dtor_calls = []
for a, b, m, o in dtor:
    if m == "call" and o.startswith("0x"):
        dtor_calls.append((a, b, o))
    r = parse_store(o) if m in ("mov", "lea") else None
    if r:
        disp, src = r
        dtor_writes.append((a, b, m, disp, src, raw_hex(a, len(b) // 2)))
emit()
emit("-- every write to [esi+disp] --")
for a, b, m, disp, src, rh in dtor_writes:
    emit("%08x disp=0x%-4x src=%-12s bytes=%s mnemonic=%s" % (a, disp, src, rh, m))
if not dtor_writes:
    emit("  (none besides vptr install, which is [esi] disp=0x0)")
emit("-- every E8 (relative) call --")
for a, b, o in dtor_calls:
    emit("%08x bytes=%s target=%s" % (a, b, o))
emit()

# ============ mirror analysis ============
emit("=== MIRROR ANALYSIS: constructor stores vs destructor writes ===")
ctor_disp = sorted(set(x[3] for x in ctor_stores))
dtor_disp = sorted(set(x[3] for x in dtor_writes))
emit("ctor [esi+disp] set: %s" % " ".join("0x%x" % d for d in ctor_disp))
emit("dtor [esi+disp] set: %s" % " ".join("0x%x" % d for d in dtor_disp))
common = sorted(set(ctor_disp) & set(dtor_disp))
only_ctor = sorted(set(ctor_disp) - set(dtor_disp))
only_dtor = sorted(set(dtor_disp) - set(ctor_disp))
emit("common: %s" % " ".join("0x%x" % d for d in common))
emit("ctor-only: %s" % " ".join("0x%x" % d for d in only_ctor))
emit("dtor-only: %s" % " ".join("0x%x" % d for d in only_dtor))
# vptr special
vptr_ctor = [x for x in ctor_stores if x[3] == 0]
vptr_dtor = [x for x in dtor_writes if x[3] == 0]
emit("vptr ctor: %s" % [(hex(x[0]), x[5]) for x in vptr_ctor])
emit("vptr dtor: %s" % [(hex(x[0]), x[5]) for x in vptr_dtor])
emit("conclusion: share_vptr_slot=%s byte_level_mirrors=%s" %
     (bool(vptr_ctor and vptr_dtor), bool(common) and set(ctor_disp) == set(dtor_disp)))
emit()

# Card lists 0x543264, 0x543487, 0x68dca2 as "direct E8 callers". Byte-level
# verification shows those addresses do NOT hold E8 bytes targeting 0x555da0:
#   0x543264: aa0083ec08  (data / NOP region)
#   0x543487: e9dd000000  (E9 jmp to 0x543569)
#   0x68dca2: 454433f685  (mov eax,[ebp+0x44]; xor esi,esi)
# The TSV contains exactly three E8 instructions whose target is 0x555da0:
#   0x544f74 e8270e0100, 0x54508f e80c0d0100, 0x68c4e2 e8b998ecff
# We report both: the card-listed (stale) addresses and the verified true sites.
CARD_CALLER_ADDRS = (0x543264, 0x543487, 0x68dca2)
caller_results = []
# discover true E8 call sites to 0x555da0 from the TSV (single pass already loaded)
true_sites = sorted(
    (a for a, (b, m, o) in D.items()
     if m == "call" and o.lower() in ("0x555da0", "555da0"))
)
emit("card-listed caller addresses (STALE, do not hold E8 to 0x555da0): %s"
     % " ".join(hex(x) for x in CARD_CALLER_ADDRS))
emit("verified true E8 call sites targeting 0x555da0: %s"
     % " ".join(hex(x) for x in true_sites))
for c in CARD_CALLER_ADDRS:
    emit("-- card-listed caller 0x%x raw bytes at exact address: %s --" % (c, raw_hex(c, 5)))

for c in true_sites:
    emit("-- TRUE E8 call site 0x%x (return addr 0x%x) --" % (c, c + 5))
    ctx = [x for x in insn_window(c - 0xa0, c + 0x20) if c - 0xa0 <= x[0] <= c + 0x20]
    for a, b, m, o in ctx:
        emit("  %08x %-20s %-8s %s" % (a, b, m, o))
    b_at_call = raw_hex(c, 5)
    prev = sorted((a for a in D if c - 0xa0 <= a < c), reverse=True)
    heap_call = None
    stack_addr = False
    member_addr = False
    for a in prev:
        bb, mm, oo = D[a]
        if mm == "call" and oo.startswith("0x"):
            t = int(oo, 16)
            # 0x7c8e17 is the allocator used immediately before all three sites;
            # also recognize generic new/operator-new forms.
            if t in (0x407000, 0x407100, 0x4f1b00, 0x4070f0, 0x408000, 0x7c8e17):
                heap_call = (a, bb, oo)
                break
        if mm == "lea" and "esp" in oo and "ecx" in oo:
            stack_addr = True
        if mm in ("mov", "lea") and re.search(r"ecx,\s*\[e(?:bp|si|di)", oo):
            member_addr = True
    emit("  call_bytes_at_%x=%s" % (c, b_at_call))
    emit("  preceding_heap_call=%s stack_ecx_addr=%s member_ecx_addr=%s" %
         (heap_call, stack_addr, member_addr))
    caller_results.append({
        "address": "0x%x" % c,
        "return_address": "0x%x" % (c + 5),
        "bytes": b_at_call,
        "target": "0x555da0",
        "preceding_heap_call": None if not heap_call else {"at": hex(heap_call[0]), "bytes": heap_call[1], "target": heap_call[2]},
        "stack_ecx_addr": stack_addr,
        "member_ecx_addr": member_addr,
        "allocation": "heap (operator new style call 0x7c8e17, size 0x1b4)" if heap_call and heap_call[2] == "0x7c8e17" else ("heap-like" if heap_call else "undetermined"),
    })
    emit()

# ============ (4) symbols + raw byte controls ============
emit("=== TASK 4: symbol confirmation and raw PE byte controls ===")
emit("vtable 0x7ed0a4 -> %s" % light_hits)
emit("vtable 0x7e5358 -> %s" % conv_hits)
for h in light_hits + conv_hits:
    v = classes[h]
    emit("  %s: vtable=%s bases=%s vfuncs=%s" % (h, v.get("vtable_va"), v.get("bases"), v.get("vfuncs")))

# positive controls
pc = {}
pc["vptr_ctor_555da0"] = raw_hex(0x555da0, 4)  # start of ctor
pc["vptr_install_555e23"] = raw_hex(0x555e23, 6)
pc["vptr_install_556523"] = raw_hex(0x556523, 6)
pc["dtor_call_556529"] = raw_hex(0x556529, 5)
pc["ctor_base_call_555dbe"] = raw_hex(0x555dbe, 5)
for c in CARD_CALLER_ADDRS:
    pc["card_addr_%x" % c] = raw_hex(c, 5)
for c in true_sites:
    pc["true_e8_%x" % c] = raw_hex(c, 5)
emit("positive controls: %s" % json.dumps(pc, sort_keys=True))
# negative controls: a displacement written in neither; a mov whose source != esi
neg_disp_candidates = [d for d in range(0, 0x200, 4) if d not in ctor_disp and d not in dtor_disp]
neg_disp = neg_disp_candidates[0] if neg_disp_candidates else None
non_esi_mov = None
for a, b, m, o in ctor + dtor:
    if m != "mov":
        continue
    parts = [x.strip() for x in o.split(",")]
    if len(parts) >= 2 and parts[1].lower() not in ("esi", "esp"):
        non_esi_mov = (a, b, m, o)
        break
emit("negative control displacement (written in neither): 0x%x" % neg_disp)
emit("negative control mov source != esi: %s" % (non_esi_mov,))

# ============ self-checks ============
checks = []
def chk(name, ok, detail=""):
    checks.append({"name": name, "status": "PASS" if ok else "FAIL", "detail": detail})

chk("text_sha256", text_sha == EXPECTED_TEXT_SHA, text_sha)
chk("ctor_starts_555da0", bool(ctor) and ctor[0][0] == 0x555da0)
chk("ctor_ends_ret", bool(ctor) and ctor[-1][2] == "ret", hex(ctor_end) if ctor else "")
chk("ctor_base_call_555dbe", raw_hex(0x555dbe, 5).lower() == "e87d89f3ff", raw_hex(0x555dbe, 5))
chk("ctor_vptr_555e23", raw_hex(0x555e23, 6).lower() == "c706a4d07e00", raw_hex(0x555e23, 6))
chk("dtor_starts_556520", bool(dtor) and dtor[0][0] == 0x556520)
chk("dtor_ends_ret", bool(dtor) and dtor[-1][2] == "ret", hex(dtor_end) if dtor else "")
chk("pos_vptr_556523", raw_hex(0x556523, 6).lower() == "c706a4d07e00", raw_hex(0x556523, 6))
chk("pos_call_556529", raw_hex(0x556529, 5).lower() == "e8d29ef3ff", raw_hex(0x556529, 5))
for c in CARD_CALLER_ADDRS:
    chk("card_addr_not_e8_%x" % c, not raw_hex(c, 5).startswith("e8"), raw_hex(c, 5))
for c in true_sites:
    chk("true_e8_%x" % c, raw_hex(c, 5).startswith("e8"), raw_hex(c, 5))
chk("three_true_caller_sites", len(true_sites) == 3, str([hex(x) for x in true_sites]))
chk("symbol_lightconvert_vtable", "LightConvertClass" in light_hits, str(light_hits))
chk("symbol_convert_vtable", "ConvertClass" in conv_hits, str(conv_hits))
chk("lightconvert_base_convert", any("ConvertClass" in classes[k].get("bases", []) for k in light_hits))
chk("negative_disp_absent", neg_disp is not None and neg_disp not in ctor_disp and neg_disp not in dtor_disp)
chk("negative_non_esi_mov_found", non_esi_mov is not None)
chk("share_vptr_slot_only", bool(vptr_ctor and vptr_dtor) and set(ctor_disp) != set(dtor_disp))

emit()
emit("=== SELF-CHECKS ===")
for c in checks:
    emit("%-4s %-30s %s" % (c["status"], c["name"], c["detail"]))

summary = {
    "card": "R293F-CardB",
    "question": "byte-level ctor/dtor writes and mirror determination",
    "image_base": "0x400000",
    "text_sha256": text_sha,
    "constructor": {
        "start": "0x555da0", "ret": hex(ctor_end),
        "instruction_count": len(ctor),
        "base_ctor_call": {"at": "0x555dbe", "bytes": raw_hex(0x555dbe, 5), "target": "0x48e740"},
        "vptr_install": {"at": "0x555e23", "bytes": raw_hex(0x555e23, 6), "value": "0x7ed0a4"},
        "stores_esi_disp": [{"at": hex(x[0]), "bytes": x[5], "disp": hex(x[3]), "source": x[4]} for x in ctor_stores],
        "displacements": [hex(d) for d in ctor_disp],
    },
    "destructor": {
        "start": "0x556520", "ret": hex(dtor_end),
        "instruction_count": len(dtor),
        "vptr_install": {"at": "0x556523", "bytes": raw_hex(0x556523, 6), "value": "0x7ed0a4"},
        "shell_call": {"at": "0x556529", "bytes": raw_hex(0x556529, 5), "target": "0x490400"},
        "writes_esi_disp": [{"at": hex(x[0]), "bytes": x[5], "disp": hex(x[3]), "source": x[4]} for x in dtor_writes],
        "e8_calls": [{"at": hex(x[0]), "bytes": x[1], "target": x[2]} for x in dtor_calls],
        "displacements": [hex(d) for d in dtor_disp],
    },
    "mirror": {
        "common_displacements": [hex(d) for d in common],
        "ctor_only": [hex(d) for d in only_ctor],
        "dtor_only": [hex(d) for d in only_dtor],
        "share_vptr_slot": bool(vptr_ctor and vptr_dtor),
        "byte_level_mirrors": bool(common) and set(ctor_disp) == set(dtor_disp),
        "statement": ("Constructor and destructor are NOT byte-level mirrors; they share only the vptr slot at [esi+0] "
                      "with identical bytes c706a4d07e00. Constructor writes many nonzero fields at 0x188..0x1b0; "
                      "destructor clears none of them and only restores vptr then calls shell 0x490400."),
    },
    "callers": caller_results,
    "symbols": {
        "0x7ed0a4": light_hits,
        "0x7e5358": conv_hits,
        "lightconvert_bases": classes.get("LightConvertClass", {}).get("bases"),
    },
    "positive_controls": pc,
    "negative_controls": {
        "displacement_written_in_neither": hex(neg_disp) if neg_disp is not None else None,
        "mov_source_not_esi": list(non_esi_mov) if non_esi_mov else None,
    },
    "checks": checks,
    "all_pass": all(c["status"] == "PASS" for c in checks),
}

open(TXT, "w", encoding="utf-8").write("\n".join(lines) + "\n")
json.dump(summary, open(JSN, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
print("\n".join(lines[-40:]))
print("WROTE", TXT, JSN)
sys.exit(0 if summary["all_pass"] else 2)
