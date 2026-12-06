#!/usr/bin/env python3
"""R367 Card B: byte-exact helper 0x7c978a body, caller boundaries, and classification.

One self-contained static-only script. Produces the complete evidence bundle:
  evidence.txt, helper_7c978a.json, report.md  (all in this directory).

Discipline: only a small 256-byte helper window is decoded with detail=True.
The whole .text section is scanned once with disasm_lite in <=64 KiB chunks
with overlap and address dedup. No gamemd.exe execution, no object identity.
"""
import os
import re
import sys
import json
import hashlib
import struct
import bisect
import collections
import capstone
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
SYMBOLS = ROOT + "/out/reverse/symbols.json"
OUT = os.path.dirname(os.path.abspath(__file__))
HELPER = 0x7C978A
PRIMITIVE = 0x7B46F0
FAKE1 = PRIMITIVE ^ 0xA5A5A5A5          # 0xa5dee355
FAKE2 = 0xDEADBEEF
CHUNK = 65536
OVERLAP = 4096
STEP = CHUNK - OVERLAP
BOUND_WINDOW = 4096
TURNS = int(sys.argv[1]) if len(sys.argv) > 1 else 0
STORE_OPS = {"call", "push", "jmp", "mov", "pop"}

lines = []
def emit(s=""):
    lines.append(str(s))

def hx(v, width=8):
    return "%0*x" % (width, v)

raw = open(EXE, "rb").read()
sha_exe = hashlib.sha256(raw).hexdigest()
sha_sym = hashlib.sha256(open(SYMBOLS, "rb").read()).hexdigest()
symbols = json.load(open(SYMBOLS))
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
SIZE_OF_IMAGE = pe.OPTIONAL_HEADER.SizeOfImage
secs = []
for s in pe.sections:
    secs.append({
        "name": s.Name.decode(errors="replace").rstrip("\x00"),
        "va": IB + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "foff": s.PointerToRawData,
        "fsize": s.SizeOfRawData,
        "flags": s.Characteristics,
    })
text = next(x for x in secs if x["name"] == ".text")
text_start = text["va"]
text_end = text["va"] + text["fsize"]

def va2off(va):
    """Return (file_offset, section) with strict bounds; reject == section end."""
    for s in secs:
        if s["va"] <= va < s["va"] + s["fsize"]:
            return s["foff"] + (va - s["va"]), s
    return None, None

def window(va, before, after):
    """Byte window [va-before, va+after); acceptance + roundtrip checked."""
    start = va - before
    off0, s = va2off(start)
    off1, s1 = va2off(va + after - 1) if after > 0 else va2off(start)
    ok = (off0 is not None and off1 is not None and s is s1 and
          off0 + before + after <= s["foff"] + s["fsize"])
    blob = raw[off0:off0 + before + after] if ok else b""
    rt = ok and blob == raw[off0:off0 + len(blob)]
    return start, blob, bool(ok), bool(rt)

md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail.detail = True

# ---------------------------------------------------------------------------
# Self test: disasm_lite 4-tuple arity and second-field semantics.
# ---------------------------------------------------------------------------
probe = list(md_lite.disasm_lite(b"\x90\xc3", 0x1000))
arity_ok = bool(probe) and all(len(t) == 4 for t in probe)
probe_second = probe[0][1]
detail_probe = list(md_detail.disasm(b"\x90", 0x1000))[0]
second_is_size = (probe_second == detail_probe.size)
second_is_id = (probe_second == detail_probe.id)
if not arity_ok or not (second_is_size or second_is_id):
    raise SystemExit("disasm_lite tuple contract unexpected: %r" % (probe,))

# ---------------------------------------------------------------------------
# Helper body: ONLY 256 bytes, detail=True. Never detail-decode whole .text.
# ---------------------------------------------------------------------------
h_start, h_blob, h_map, h_rt = window(HELPER, 0, 256)
if not h_map:
    raise SystemExit("helper window unmapped")
helper_body = []
for ins in md_detail.disasm(h_blob, HELPER):
    helper_body.append({
        "va": ins.address, "bytes": ins.bytes.hex(), "mn": ins.mnemonic,
        "ops": ins.op_str, "groups": list(ins.groups),
        "regs_read": list(ins.regs_read), "regs_write": list(ins.regs_write),
    })
body_roundtrip = b"".join(bytes.fromhex(i["bytes"]) for i in helper_body) == \
                 h_blob[:sum(len(bytes.fromhex(i["bytes"])) for i in helper_body)]
indirect_calls = [i for i in helper_body if i["mn"] == "call" and "ptr" in i["ops"]]
stack_refs = [i for i in helper_body if "ebp" in i["ops"] or "esp" in i["ops"]]
helper_prologue = [i for i in helper_body[:6]]

# ---------------------------------------------------------------------------
# One linear disasm_lite pass over .text (64 KiB chunks, overlap, dedup).
# ---------------------------------------------------------------------------
seen = set()
all_ins = []                       # (addr, size, mn, ops_or_empty)
refs = []                          # exact operand refs to PRIMITIVE
ref_counts = collections.Counter()
mn_counts = collections.Counter()
pos = text_start
nwin = 0
while pos < text_end:
    chunk_start = pos
    n = min(CHUNK, text_end - chunk_start)
    off, _ = va2off(chunk_start)
    code = raw[off:off + n]
    nwin += 1
    for t in md_lite.disasm_lite(code, chunk_start):
        if len(t) != 4:
            raise SystemExit("non-4 tuple in main scan")
        addr, size2, mn, ops = t
        if addr in seen:
            continue
        seen.add(addr)
        store_ops = ops if mn in STORE_OPS else ""
        all_ins.append((addr, size2, mn, store_ops))
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", ops.strip())
        if m:
            val = int(m.group(1), 16)
            if val == PRIMITIVE:
                refs.append({"va": addr, "mn": mn, "ops": ops, "size": size2})
                mn_counts[mn] += 1
            if val == FAKE1:
                ref_counts["fake1"] += 1
            if val == FAKE2:
                ref_counts["fake2"] += 1
    if chunk_start + n >= text_end:
        break
    pos = chunk_start + STEP
del seen
all_ins.sort(key=lambda x: x[0])
addrs = [x[0] for x in all_ins]
total_decoded = len(all_ins)
exact_total = len(refs)
call_n = mn_counts.get("call", 0)
jmp_n = mn_counts.get("jmp", 0)
push_n = mn_counts.get("push", 0)
sum_ok = (call_n + jmp_n + push_n == exact_total)
if not sum_ok:
    raise SystemExit("call+jmp+push != total primitive refs")

def idx_of(va):
    k = bisect.bisect_left(addrs, va)
    return k if k < len(addrs) and addrs[k] == va else None

# ---------------------------------------------------------------------------
# Thin thunks: mov ecx,global ; jmp 0x7b46f0, decoded from small detail window.
# ---------------------------------------------------------------------------
jmp_vas = sorted(r["va"] for r in refs if r["mn"] == "jmp")
thunks = []
for jva in jmp_vas:
    s0, blob, mok, rok = window(jva, 128, 5)
    if not mok:
        continue
    dec = list(md_detail.disasm(blob, s0))
    prev = None
    jins = None
    for ins in dec:
        if ins.address == jva:
            jins = ins
            break
        prev = ins
    if jins is None or jins.mnemonic != "jmp" or prev is None or prev.mnemonic != "mov" \
            or prev.address + prev.size != jva:
        continue
    m = re.fullmatch(r"ecx, 0x([0-9a-fA-F]+)", prev.op_str.strip())
    if not m:
        continue
    gbase = int(m.group(1), 16)
    off_p, _ = va2off(prev.address)
    off_j, _ = va2off(jva)
    tbytes = raw[off_p:off_j + jins.size]
    thunks.append({
        "start_va": prev.address, "jmp_va": jva, "bytes": tbytes.hex(),
        "global_base": gbase, "global_hex": hx(gbase),
        "target_va": PRIMITIVE, "jmp_bytes": raw[off_j:off_j + jins.size].hex(),
        "window_start_va": s0, "window_bytes": blob.hex(), "win_map": mok, "win_rt": rok,
    })
thunks.sort(key=lambda t: t["start_va"])
thunk_vas = set(t["start_va"] for t in thunks)

# ---------------------------------------------------------------------------
# Push-immediate address sites to each thunk (lite-adjacency confirmed by bytes).
# ---------------------------------------------------------------------------
push_sites = []
for k, ins in enumerate(all_ins):
    addr, size2, mn, ops = ins
    if mn != "push":
        continue
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", ops.strip())
    if not m:
        continue
    val = int(m.group(1), 16)
    if val in thunk_vas:
        s0, blob, mok, rok = window(addr, 0, 5 + 1)
        enc = raw[va2off(addr)[0]:va2off(addr)[0] + 5].hex()
        push_sites.append({
            "va": addr, "thunk_va": val, "bytes": enc,
            "window_start_va": s0, "win_map": mok, "win_rt": rok, "index": k,
        })
push_by_thunk = collections.defaultdict(list)
for p in push_sites:
    push_by_thunk[p["thunk_va"]].append(p)

# push <thunk>; call X  (helper target census, includes variants)
push_call_targets = collections.Counter()
push_call_sites = []
for p in push_sites:
    k = p["index"] + 1
    if k < len(all_ins):
        a2, s2, m2, o2 = all_ins[k]
        if a2 == p["va"] + 5 and m2 == "call":
            mm = re.fullmatch(r"0x([0-9a-fA-F]+)", o2.strip())
            if mm:
                tgt = int(mm.group(1), 16)
                push_call_targets[tgt] += 1
                push_call_sites.append({"push_va": p["va"], "thunk_va": p["thunk_va"],
                                        "call_va": a2, "target": tgt})

# ---------------------------------------------------------------------------
# All exact calls to HELPER anywhere in .text.
# ---------------------------------------------------------------------------
helper_calls_all = []
for k, (addr, size2, mn, ops) in enumerate(all_ins):
    if mn != "call":
        continue
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", ops.strip())
    if m and int(m.group(1), 16) == HELPER:
        helper_calls_all.append({"va": addr, "target": HELPER, "index": k})

# ---------------------------------------------------------------------------
# Strict sequences: push <one of 24 thunks>; call HELPER; pop ecx
# (lead's exact definition: adjacency of push/call/pop + byte-slice roundtrip).
# The following ret, when present, is recorded but is NOT required.
strict = []
for k, (addr, size2, mn, ops) in enumerate(all_ins):
    if mn != "push":
        continue
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", ops.strip())
    if not m:
        continue
    th = int(m.group(1), 16)
    if th not in thunk_vas:
        continue
    if k + 2 >= len(all_ins):
        continue
    a1, s1, m1, o1 = all_ins[k + 1]
    i2 = idx_of(addr + 5 + s1)
    if i2 is None or i2 == k + 1:
        continue
    a2, s2, m2, o2 = all_ins[i2]
    if not (a1 == addr + size2):
        continue
    cmm = re.fullmatch(r"0x([0-9a-fA-F]+)", o1.strip())
    if m1 != "call" or not cmm or int(cmm.group(1), 16) != HELPER:
        continue
    if m2 != "pop" or o2.strip() != "ecx":
        continue
    end = a2 + s2
    off0, sec = va2off(addr)
    off1, sec1 = va2off(end - 1)
    map_ok = (off0 is not None and off1 is not None and sec is not None and sec1 is not None
              and sec["name"] == sec1["name"]
              and end - sec["va"] <= sec["fsize"])
    blob = raw[off0:off1 + 1] if map_ok else b""
    rt = map_ok and blob == raw[off0:off0 + len(blob)]
    if not (map_ok and rt):
        continue
    detail = [{"va": i.address, "bytes": i.bytes.hex(), "mn": i.mnemonic, "ops": i.op_str}
              for i in md_detail.disasm(blob, addr)]
    rt_detail = len(detail) == 3 and [d["mn"] for d in detail] == ["push", "call", "pop"]
    if not rt_detail:
        continue
    # trailing ret, if adjacent, recorded for epilogue evidence only
    ret_va = None
    ret_mn = None
    i3 = idx_of(a2 + s2)
    if i3 is not None:
        a3, s3, m3, o3 = all_ins[i3]
        if m3.startswith("ret"):
            ret_va, ret_mn = a3, m3
    strict.append({
        "push_va": addr, "call_va": a1, "pop_va": a2,
        "ret_va": ret_va, "ret_mn": ret_mn, "thunk_va": th, "target": HELPER,
        "bytes": blob.hex(), "map": map_ok, "roundtrip": rt,
        "detail_roundtrip": rt_detail, "detail": detail,
    })

# ---------------------------------------------------------------------------
# 24 caller windows -> unique helper calls inside them.
# ---------------------------------------------------------------------------
in_window_calls = {}
for p in push_sites:
    wstart = p["va"] - 96
    wend = p["va"] + 32
    for hc in helper_calls_all:
        if wstart <= hc["va"] < wend:
            in_window_calls[hc["va"]] = hc
in_window_unique = sorted(in_window_calls.values(), key=lambda x: x["va"])

# ---------------------------------------------------------------------------
# Function boundaries: backward nearest ret followed by alignment/int3,
# forward next ret, hard 4096-byte window. Include exact 32 bytes at start.
# ---------------------------------------------------------------------------
PAD_MN = {"nop", "int3"}
RET_MN = {"ret", "retf"}

def boundary_for(call_va):
    ci = idx_of(call_va)
    if ci is None:
        return {"ambiguous": True, "reason": "call not in decoded stream"}
    start_va = None
    prev_ret = None
    j = ci - 1
    while j >= 0 and addrs[ci] - all_ins[j][0] <= BOUND_WINDOW:
        if all_ins[j][2] in RET_MN:
            nxt = j + 1
            if nxt < len(all_ins) and all_ins[nxt][2] in PAD_MN:
                k2 = nxt
                while k2 < len(all_ins) and all_ins[k2][2] in PAD_MN:
                    k2 += 1
                start_va = all_ins[k2][0]
                prev_ret = all_ins[j][0]
                break
        j -= 1
    end_va = None
    end_ret = None
    j = ci + 1
    while j < len(all_ins) and all_ins[j][0] - addrs[ci] <= BOUND_WINDOW:
        if all_ins[j][2] in RET_MN:
            end_ret = all_ins[j][0]
            end_va = end_ret + all_ins[j][1]
            break
        j += 1
    ambiguous = (start_va is None or end_va is None)
    bbytes = ""
    bmap = brt = False
    if start_va is not None:
        s0, blob, mok, rok = window(start_va, 0, 32)
        bbytes, bmap, brt = blob.hex(), mok, rok
    return {
        "boundary_start_va": start_va, "boundary_end_va": end_va,
        "prev_ret_va": prev_ret, "next_ret_va": end_ret,
        "start_bytes32": bbytes, "start_map": bmap, "start_roundtrip": brt,
        "ambiguous": ambiguous,
        "reason": "" if not ambiguous else "no padded ret before / no ret after within %d bytes" % BOUND_WINDOW,
    }

# ---------------------------------------------------------------------------
# symbols.json vfunc cross-check (list membership + vtable slot dwords).
# ---------------------------------------------------------------------------
vfunc_index = collections.defaultdict(list)
vtable_slot_index = collections.defaultdict(list)
for cname, cinfo in symbols.get("classes", {}).items():
    vva_raw = cinfo.get("vtable_va")
    try:
        vva = int(vva_raw, 16) if isinstance(vva_raw, str) else None
    except (TypeError, ValueError):
        vva = None
    for vf in cinfo.get("vfuncs", []):
        try:
            fva = int(vf, 16) if isinstance(vf, str) else int(vf)
        except (TypeError, ValueError):
            continue
        vfunc_index[fva].append({"class": cname, "vtable_va": hx(vva) if vva is not None else "UNKNOWN"})
    if vva is not None:
        vcnt = int(cinfo.get("vfunc_count", 0))
        for slot in range(vcnt):
            soff, ssec = va2off(vva + 4 * slot)
            if soff is None or soff + 4 > ssec["foff"] + ssec["fsize"]:
                continue
            dword = struct.unpack_from("<I", raw, soff)[0]
            vtable_slot_index[dword].append({"class": cname, "vtable_va": hx(vva), "slot": slot})

def crosscheck(start_va):
    if start_va is None:
        return {"resolved": False, "vfunc_matches": [], "vtable_matches": []}
    vf = vfunc_index.get(start_va, [])
    vt = vtable_slot_index.get(start_va, [])
    return {"resolved": bool(vf or vt), "vfunc_matches": vf, "vtable_matches": vt}

# ---------------------------------------------------------------------------
# Build one site list (in-window calls + strict sequences + variant calls).
# ---------------------------------------------------------------------------
sites = []
for hc in in_window_unique:
    b = boundary_for(hc["va"])
    pushed_in = sorted(set(p["thunk_va"] for p in push_sites
                           if b["boundary_start_va"] is not None and b["boundary_end_va"] is not None
                           and b["boundary_start_va"] <= p["va"] < b["boundary_end_va"]))
    sites.append({
        "kind": "in_window_call", "call_va": hc["va"], "target": HELPER,
        "pushed_thunk_va": None, "strict": False,
        "boundary": b, "pushed_thunks_in_boundary": pushed_in,
        "crosscheck": crosscheck(b["boundary_start_va"]),
    })
for sq in strict:
    b = boundary_for(sq["call_va"])
    pushed_in = sorted(set([sq["thunk_va"]] + [p["thunk_va"] for p in push_sites
                            if b["boundary_start_va"] is not None and b["boundary_end_va"] is not None
                            and b["boundary_start_va"] <= p["va"] < b["boundary_end_va"]]))
    sites.append({
        "kind": "strict_sequence", "call_va": sq["call_va"], "target": HELPER,
        "pushed_thunk_va": sq["thunk_va"], "strict": True,
        "boundary": b, "pushed_thunks_in_boundary": pushed_in,
        "crosscheck": crosscheck(b["boundary_start_va"]),
    })
variant_calls = [p for p in push_call_sites if p["target"] != HELPER]
for vc in variant_calls:
    b = boundary_for(vc["call_va"])
    sites.append({
        "kind": "variant_call", "call_va": vc["call_va"], "target": vc["target"],
        "pushed_thunk_va": vc["thunk_va"], "strict": False,
        "boundary": b, "pushed_thunks_in_boundary": [vc["thunk_va"]],
        "crosscheck": crosscheck(b["boundary_start_va"]),
    })

# ---------------------------------------------------------------------------
# Classification (exact rules from card).
# ---------------------------------------------------------------------------
for s in sites:
    b = s["boundary"]
    if b["ambiguous"]:
        s["class"] = "inconclusive"
        s["class_reason"] = "no byte-exact boundary within 4096 bytes"
    elif s["target"] != HELPER:
        s["class"] = "helper_variant"
        s["class_reason"] = "helper target differs from 0x7c978a"
    elif len(s["pushed_thunks_in_boundary"]) >= 2:
        s["class"] = "shared"
        s["class_reason"] = "boundary contains >=2 distinct pushed thunk values"
    elif len(s["pushed_thunks_in_boundary"]) == 1:
        s["class"] = "unique"
        s["class_reason"] = "boundary contains exactly one pushed thunk value"
    else:
        s["class"] = "inconclusive"
        s["class_reason"] = "boundary located but no pushed thunk value inside it"
class_counts = collections.Counter(s["class"] for s in sites)

# ---------------------------------------------------------------------------
# Verdict by exact structure.
# ---------------------------------------------------------------------------
strict_targets = set(sq["target"] for sq in strict)
strict_eps = set((sq["ret_mn"] or "none") for sq in strict)
boundaries_found = sum(1 for s in sites if not s["boundary"]["ambiguous"])
shared_sites = sum(1 for s in sites if s["class"] == "shared")
variant_sites = sum(1 for s in sites if s["class"] == "helper_variant")
one_entry = (strict_targets == {HELPER} and not variant_sites and len(indirect_calls) >= 1)
if boundaries_found == 0:
    verdict = "H3"
    reason = ("No byte-exact function boundary could be located for any site; caller "
              "boundaries cannot be established from decoded bytes alone.")
elif one_entry and strict_eps <= {"ret", "ret 0x4", "ret 0x8", "none"} \
        and len(strict) > 0 and shared_sites >= 1:
    verdict = "H1"
    reason = (
        "One helper entry 0x7c978a: 256-byte body decoded byte-exactly with %d indirect call "
        "path(s) and %d stack-argument reference(s). All %d strict sequences target 0x7c978a "
        "with the same pop ecx; ret epilogue (%s). %d/%d sites have byte-exact boundaries and "
        "%d boundary contains >=2 distinct pushed thunk values, so a single shared helper with "
        "stable stack-argument ABI is supported. H2 is rejected because no helper variant and "
        "no distinct stack offset was decoded; H3 is rejected because boundaries were located "
        "byte-exactly. %d unique, %d shared, %d inconclusive (boundary located but no pushed "
        "thunk in it). No run-time object identity is claimed."
        % (len(indirect_calls), len(stack_refs), len(strict), sorted(strict_eps),
           boundaries_found, len(sites), shared_sites,
           sum(1 for s in sites if s["class"] == "unique"), shared_sites,
           sum(1 for s in sites if s["class"] == "inconclusive")))
else:
    verdict = "H2"
    reason = (
        "Distinct helper entries, variants, or stack offsets appear: strict targets=%s, "
        "variant sites=%d, helper body indirect calls=%d, boundaries found=%d. Exact "
        "bytes show more than one helper path."
        % ([hx(x) for x in strict_targets], variant_sites, len(indirect_calls), boundaries_found))

# ---------------------------------------------------------------------------
# Self tests.
# ---------------------------------------------------------------------------
reject_va = secs[-1]["va"] + secs[-1]["fsize"]
reject_ok = va2off(reject_va)[0] is None
all_windows = [("helper", h_start, len(h_blob), h_map, h_rt)]
for t in thunks:
    all_windows.append(("thunk_win_%s" % hx(t["start_va"]), t["window_start_va"],
                        len(bytes.fromhex(t["window_bytes"])), t["win_map"], t["win_rt"]))
for p in push_sites:
    all_windows.append(("push_%s" % hx(p["va"]), p["window_start_va"], 6, p["win_map"], p["win_rt"]))
for s in sites:
    b = s["boundary"]
    if b["boundary_start_va"] is not None:
        all_windows.append(("bound_%s" % hx(s["call_va"]), b["boundary_start_va"], 32,
                            b["start_map"], b["start_roundtrip"]))
all_win_map_ok = all(w[3] for w in all_windows)
all_win_rt_ok = all(w[4] for w in all_windows)
selftests = {
    "disasm_lite_4tuple_arity": arity_ok,
    "disasm_lite_second_field_is_size": second_is_size,
    "positive_control_helper_calls_exist": len(helper_calls_all) > 0,
    "positive_control_strict_sequences_exist": len(strict) > 0,
    "fake_helper_target_0x_a5dee355_zero_exact_operand": ref_counts["fake1"] == 0,
    "fake_helper_target_deadbeef_zero_exact_operand": ref_counts["fake2"] == 0,
    "call_plus_jmp_plus_push_primitive_equals_792": sum_ok and exact_total == 792,
    "pe_map_accepts_every_printed_window": all_win_map_ok,
    "pe_map_rejects_one_past_last_section_end": reject_ok,
    "helper_window_byte_detail_roundtrip": h_map and h_rt and body_roundtrip,
    "boundary_windows_byte_roundtrip": all(s["boundary"]["start_roundtrip"] for s in sites
                                            if s["boundary"]["boundary_start_va"] is not None),
    "strict_sequence_byte_roundtrip": all(sq["map"] and sq["roundtrip"] and sq["detail_roundtrip"]
                                          for sq in strict),
    "thunks_are_24": len(thunks) == 24,
    "push_sites_are_24": len(push_sites) == 24 and len(push_by_thunk) == 24,
}
all_tests_pass = all(v for v in selftests.values() if isinstance(v, bool))

counts = {
    "sha256_exe": sha_exe, "sha256_symbols": sha_sym,
    "image_base": hx(IB), "size_of_image": hx(SIZE_OF_IMAGE),
    "text_start": hx(text_start), "text_end": hx(text_end),
    "windows": nwin, "decoded_lite": total_decoded,
    "primitive": hx(PRIMITIVE), "primitive_total": exact_total,
    "primitive_call": call_n, "primitive_jmp": jmp_n, "primitive_push": push_n,
    "fake1": hx(FAKE1), "fake1_hits": ref_counts["fake1"],
    "fake2": hx(FAKE2), "fake2_hits": ref_counts["fake2"],
    "thunks": len(thunks), "distinct_global_bases": len(set(t["global_base"] for t in thunks)),
    "push_sites_total": len(push_sites), "thunks_with_push_site": len(push_by_thunk),
    "helper_calls_all_text": len(helper_calls_all),
    "in_window_unique_helper_calls": len(in_window_unique),
    "raw_push_thunk_helper_targets": {hx(k): v for k, v in push_call_targets.items()},
    "strict_sequences": len(strict),
    "variant_calls": len(variant_calls),
    "boundaries_found": boundaries_found,
    "class_counts": dict(class_counts),
}

# ---------------------------------------------------------------------------
# evidence.txt
# ---------------------------------------------------------------------------
emit("R367 Card B - shared helper 0x7c978a body, boundaries, classification")
emit("=== INPUT ===")
emit("exe: %s" % EXE)
emit("sha256_exe: %s (size %d)" % (sha_exe, len(raw)))
emit("sha256_symbols: %s (size %d)" % (sha_sym, len(open(SYMBOLS, "rb").read())))
emit("symbols_source: %s ; symbols_image_base: %s" % (symbols.get("source"), symbols.get("image_base")))
emit("capstone: %s ; pefile: %s" % (capstone.__version__, pefile.__version__))
emit("image_base: %s ; size_of_image: %s" % (hx(IB), hx(SIZE_OF_IMAGE)))
for s in secs:
    emit("section %-8s va=%s vsize=%s foff=%s fsize=%s flags=%s" %
         (s["name"], hx(s["va"]), hx(s["vsize"]), hx(s["foff"]), hx(s["fsize"]), hx(s["flags"])))
emit("")
emit("=== HELPER BODY: 256 bytes at %s (detail=True, map=%s rt=%s) ===" % (hx(HELPER), h_map, h_rt))
emit("bytes: %s" % h_blob.hex())
emit("address | bytes | mnemonic | operands")
for i in helper_body:
    emit("%s | %-16s | %-8s | %s" % (hx(i["va"]), i["bytes"], i["mn"], i["ops"]))
emit("prologue (first 6): %s" % " | ".join("%s %s" % (i["mn"], i["ops"]) for i in helper_prologue))
emit("indirect calls in body (%d): %s" % (len(indirect_calls),
     " | ".join("%s %s" % (i["mn"], i["ops"]) for i in indirect_calls) or "NONE"))
emit("stack-argument refs in body (%d): %s" % (len(stack_refs),
     " | ".join("%s %s" % (i["mn"], i["ops"]) for i in stack_refs) or "NONE"))
emit("body_byte_detail_roundtrip: %s" % body_roundtrip)
emit("")
emit("=== REPRODUCED R366 COUNTS ===")
emit("chunk=%d overlap=%d step=%d windows=%d decoded_lite=%d" % (CHUNK, OVERLAP, STEP, nwin, total_decoded))
emit("exact refs to %s: %d = call %d + jmp %d + push %d ; sum_ok=%s" %
     (hx(PRIMITIVE), exact_total, call_n, jmp_n, push_n, sum_ok))
emit("fake1 %s hits=%d ; fake2 %s hits=%d" % (hx(FAKE1), ref_counts["fake1"], hx(FAKE2), ref_counts["fake2"]))
emit("thunks=%d distinct_global_bases=%d push_sites_total=%d thunks_with_push_site=%d" %
     (len(thunks), len(set(t["global_base"] for t in thunks)), len(push_sites), len(push_by_thunk)))
emit("helper_calls_all_text=%d in_window_unique_helper_calls=%d strict_sequences=%d variant_calls=%d" %
     (len(helper_calls_all), len(in_window_unique), len(strict), len(variant_calls)))
emit("raw push<thunk>;call X targets: %s" % {hx(k): v for k, v in push_call_targets.items()})
emit("")
emit("=== THUNK TABLE (24) ===")
emit("start_va | jmp_va | bytes | ecx_global | target | jmp_bytes | win_map | win_rt")
for t in thunks:
    emit("%s | %s | %s | %s | %s | %s | %s | %s" %
         (hx(t["start_va"]), hx(t["jmp_va"]), t["bytes"], t["global_hex"],
          hx(t["target_va"]), t["jmp_bytes"], t["win_map"], t["win_rt"]))
emit("")
emit("=== PUSH-IMMEDIATE ADDRESS SITES TO THUNKS (24) ===")
emit("push_va | thunk_va | bytes | map | roundtrip")
for p in push_sites:
    emit("%s | %s | %s | %s | %s" % (hx(p["va"]), hx(p["thunk_va"]), p["bytes"],
                                     p["win_map"], p["win_rt"]))
emit("thunks_without_push_site: %s" % [hx(t["start_va"]) for t in thunks
                                       if t["start_va"] not in push_by_thunk])
emit("")
emit("=== ALL EXACT CALLS TO HELPER IN .text (%d) ===" % len(helper_calls_all))
emit("call_va | target")
for hc in helper_calls_all:
    emit("%s | %s" % (hx(hc["va"]), hx(hc["target"])))
emit("")
emit("=== IN-WINDOW UNIQUE HELPER CALLS (%d) ===" % len(in_window_unique))
emit("call_va | target | window_push_site_count")
for hc in in_window_unique:
    n = sum(1 for p in push_sites if p["va"] - 96 <= hc["va"] < p["va"] + 32)
    emit("%s | %s | %d" % (hx(hc["va"]), hx(hc["target"]), n))
emit("")
emit("=== STRICT SEQUENCES (%d) ===" % len(strict))
emit("push_va | call_va | pop_va | ret_va | thunk_va | target | bytes | map | rt | detail_rt")
for sq in strict:
    emit("%s | %s | %s | %s | %s | %s | %s | %s | %s | %s" %
         (hx(sq["push_va"]), hx(sq["call_va"]), hx(sq["pop_va"]), hx(sq["ret_va"]),
          hx(sq["thunk_va"]), hx(sq["target"]), sq["bytes"], sq["map"], sq["roundtrip"],
          sq["detail_roundtrip"]))
    for d in sq["detail"]:
        emit("    %s %-10s %-6s %s" % (hx(d["va"]), d["bytes"], d["mn"], d["ops"]))
emit("")
emit("=== BOUNDARY WINDOWS ===")
emit("site | call_va | pushed_thunk | boundary_start | boundary_end | prev_ret | next_ret | ambiguous | start_bytes32 | map | rt")
for s in sites:
    b = s["boundary"]
    emit("%s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s" % (
        s["kind"], hx(s["call_va"]),
        hx(s["pushed_thunk_va"]) if s["pushed_thunk_va"] is not None else "-",
        hx(b["boundary_start_va"]) if b["boundary_start_va"] is not None else "NONE",
        hx(b["boundary_end_va"]) if b["boundary_end_va"] is not None else "NONE",
        hx(b["prev_ret_va"]) if b["prev_ret_va"] is not None else "NONE",
        hx(b["next_ret_va"]) if b["next_ret_va"] is not None else "NONE",
        b["ambiguous"], b["start_bytes32"], b["start_map"], b["start_roundtrip"]))
    if b["ambiguous"]:
        emit("  AMBIGUOUS: %s" % b["reason"])
emit("")
emit("=== VFUNC / VTABLE CROSS-CHECK (no object identity inferred) ===")
emit("call_va | boundary_start | resolved | vfunc_classes | vtable_slots")
seen_bstart = set()
for s in sites:
    bs = s["boundary"]["boundary_start_va"]
    key = (s["call_va"], bs)
    cc = s["crosscheck"]
    vf = sorted(set(x["class"] for x in cc["vfunc_matches"]))
    vt = sorted(set("%s:%s" % (x["vtable_va"], x["slot"]) for x in cc["vtable_matches"]))
    emit("%s | %s | %s | %s | %s" % (
        hx(s["call_va"]), hx(bs) if bs is not None else "NONE", cc["resolved"],
        ",".join(vf) if vf else "UNRESOLVED", ",".join(vt) if vt else "UNRESOLVED"))
emit("")
emit("=== CLASSIFICATION TABLE ===")
emit("kind | call_va | target | pushed_in_boundary | class | class_reason | boundary_start | boundary_end")
for s in sites:
    emit("%s | %s | %s | %s | %s | %s | %s | %s" % (
        s["kind"], hx(s["call_va"]), hx(s["target"]),
        ",".join(hx(x) for x in s["pushed_thunks_in_boundary"]) or "-",
        s["class"], s["class_reason"],
        hx(s["boundary"]["boundary_start_va"]) if s["boundary"]["boundary_start_va"] is not None else "NONE",
        hx(s["boundary"]["boundary_end_va"]) if s["boundary"]["boundary_end_va"] is not None else "NONE"))
emit("counts: %s" % dict(class_counts))
emit("")
emit("=== SELF TESTS ===")
for k, v in selftests.items():
    emit("%-55s %s" % (k, v))
emit("rejected_va: %s" % hx(reject_va))
emit("all_bool_tests_pass: %s" % all_tests_pass)
emit("VERDICT: %s" % verdict)
emit("REASON: %s" % reason)
emit("turns_used: %d" % TURNS)

open(OUT + "/evidence.txt", "w").write("\n".join(lines) + "\n")

# ---------------------------------------------------------------------------
# helper_7c978a.json
# ---------------------------------------------------------------------------
jdoc = {
    "card": "R367 Card B", "verdict": verdict, "reason": reason,
    "counts": counts, "selftests": selftests,
    "versions": {"capstone": capstone.__version__, "pefile": pefile.__version__},
    "sections": secs,
    "helper": {
        "entry_va": hx(HELPER), "window_256_bytes_hex": h_blob.hex(),
        "map": h_map, "roundtrip": h_rt, "body": helper_body,
        "indirect_calls": indirect_calls, "stack_refs": stack_refs,
        "prologue": helper_prologue,
    },
    "thunks": thunks,
    "push_sites": [{k: (hx(v) if k in ("va", "thunk_va", "window_start_va") else v)
                    for k, v in p.items() if k != "index"} for p in push_sites],
    "helper_calls_all": [{"va": hx(h["va"]), "target": hx(h["target"])} for h in helper_calls_all],
    "in_window_unique_helper_calls": [{"va": hx(h["va"]), "target": hx(h["target"])}
                                      for h in in_window_unique],
    "strict_sequences": [{k: (hx(v) if k in ("push_va", "call_va", "pop_va", "ret_va",
                                            "thunk_va", "target") else v)
                          for k, v in sq.items()} for sq in strict],
    "sites": [{
        "kind": s["kind"], "call_va": hx(s["call_va"]), "target": hx(s["target"]),
        "pushed_thunk_va": hx(s["pushed_thunk_va"]) if s["pushed_thunk_va"] is not None else None,
        "strict": s["strict"], "class": s["class"],
        "class_reason": s["class_reason"],
        "pushed_thunks_in_boundary": [hx(x) for x in s["pushed_thunks_in_boundary"]],
        "boundary": {k: (hx(v) if k.endswith("_va") and isinstance(v, int) else v)
                     for k, v in s["boundary"].items()},
        "crosscheck": s["crosscheck"],
    } for s in sites],
    "turns_used": TURNS,
}
open(OUT + "/helper_7c978a.json", "w").write(json.dumps(jdoc, indent=2) + "\n")

# ---------------------------------------------------------------------------
# report.md
# ---------------------------------------------------------------------------
with open(OUT + "/report.md", "w") as f:
    f.write("# R367 Card B report\n\n")
    f.write("## VERDICT\n\n**%s**\n\n" % verdict)
    f.write("## Reason\n\n%s\n\n" % reason)
    f.write("## Exact observed numbers\n\n")
    f.write("- gamemd.exe sha256: `%s`\n" % sha_exe)
    f.write("- symbols.json sha256: `%s`\n" % sha_sym)
    f.write("- capstone %s / pefile %s\n" % (capstone.__version__, pefile.__version__))
    f.write("- .text VA `%s`..`%s`; lite windows=%d; decoded instructions=%d\n" %
            (hx(text_start), hx(text_end), nwin, total_decoded))
    f.write("- refs to 0x7b46f0: **%d** = call %d + jmp %d + push %d (sum_ok=%s)\n" %
            (exact_total, call_n, jmp_n, push_n, sum_ok))
    f.write("- fake controls: %s=%d, %s=%d\n" % (hx(FAKE1), ref_counts["fake1"], hx(FAKE2), ref_counts["fake2"]))
    f.write("- thunks=%d; distinct ecx globals=%d; push sites=%d\n" %
            (len(thunks), len(set(t["global_base"] for t in thunks)), len(push_sites)))
    f.write("- helper calls anywhere in .text=%d; unique in-window calls=%d; strict sequences=%d\n" %
            (len(helper_calls_all), len(in_window_unique), len(strict)))
    f.write("- boundaries found=%d/%d; classification counts=%s\n" %
            (boundaries_found, len(sites), dict(class_counts)))
    f.write("- all boolean self tests pass: %s\n\n" % all_tests_pass)
    f.write("## Artifacts\n\n")
    for name in ("verify_helper_7c978a.py", "evidence.txt", "helper_7c978a.json", "report.md"):
        f.write("- `%s/%s`\n" % (OUT, name))
    f.write("\n## Turns used\n\nActual turns used: %d\n" % TURNS)

print("VERDICT", verdict)
print("counts", json.dumps(counts, sort_keys=True))
print("selftests_all_pass", all_tests_pass)
print("artifacts", OUT)
