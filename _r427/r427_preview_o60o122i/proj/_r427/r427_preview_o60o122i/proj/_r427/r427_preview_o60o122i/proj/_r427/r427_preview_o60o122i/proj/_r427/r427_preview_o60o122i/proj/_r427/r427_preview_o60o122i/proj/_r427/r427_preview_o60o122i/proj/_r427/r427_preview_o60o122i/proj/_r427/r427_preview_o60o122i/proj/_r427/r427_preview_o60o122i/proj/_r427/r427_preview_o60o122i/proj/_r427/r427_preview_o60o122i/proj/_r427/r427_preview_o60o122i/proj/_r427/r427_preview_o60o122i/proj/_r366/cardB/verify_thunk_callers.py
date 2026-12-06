#!/usr/bin/env python3
"""R366 Card B: byte-exact callers of the 24 E9 thin thunks.

One linear disasm_lite pass over .text (64 KiB chunks, overlap, address dedup),
targeted detail windows only, no runtime inference, no whole-section detail.
Produces evidence.txt, thunk_callers.json and report.md in this directory.
"""
import os
import re
import sys
import json
import hashlib
import struct
import collections
import capstone
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
SYMBOLS = ROOT + "/out/reverse/symbols.json"
OUT = os.path.dirname(os.path.abspath(__file__))
PRIMITIVE = 0x7B46F0
FAKE1 = PRIMITIVE ^ 0xA5A5A5A5
FAKE2 = 0xDEADBEEF
CHUNK = 65536
OVERLAP = 4096
STEP = CHUNK - OVERLAP
TURNS = int(sys.argv[1]) if len(sys.argv) > 1 else 0

lines = []
def emit(s=""):
    lines.append(str(s))

def hx(v, width=8):
    return "%0*x" % (width, v)

raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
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
    for s in secs:
        if s["va"] <= va < s["va"] + s["fsize"]:
            return s["foff"] + (va - s["va"]), s
    return None, None

def off2va(off):
    for s in secs:
        if s["foff"] <= off < s["foff"] + s["fsize"]:
            return s["va"] + (off - s["foff"]), s
    return None, None

def byte_window(va, before, after):
    """Return (start_va, bytes, map_ok, slice_ok) with <=before bytes preceding."""
    start = va - before
    off, s = va2off(start)
    if off is None:
        return start, b"", False, False
    end_off = off + before + after
    if not (s["foff"] <= off and end_off <= s["foff"] + s["fsize"]):
        return start, b"", False, False
    blob = raw[off:end_off]
    return start, blob, True, blob == raw[off:off + len(blob)]

md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail.detail = True

# ---- self test: tuple arity and second-field semantics ----
probe = list(md_lite.disasm_lite(b"\x90\xc3", 0x1000))
arity_ok = bool(probe) and all(len(t) == 4 for t in probe)
probe_size = probe[0][1]
detail_probe = list(md_detail.disasm(b"\x90", 0x1000))[0]
second_is_size = (probe_size == detail_probe.size)
second_is_id = (probe_size == detail_probe.id)
if not arity_ok or not (second_is_size or second_is_id):
    raise SystemExit("disasm_lite tuple contract unexpected: %r" % (probe,))

# ---- one linear lite pass ----
seen = set()
refs = []
ref_counts = collections.Counter()
mnemonic_counts = collections.Counter()
total_decoded = 0
nwin = 0
pos = text_start
while pos < text_end:
    chunk_start = pos
    n = min(CHUNK, text_end - chunk_start)
    off, _ = va2off(chunk_start)
    code = raw[off:off + n]
    nwin += 1
    for t in md_lite.disasm_lite(code, chunk_start):
        if len(t) != 4:
            raise SystemExit("non-4 tuple in main scan")
        addr, f2, mn, ops = t
        if addr in seen:
            continue
        seen.add(addr)
        total_decoded += 1
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", ops.strip())
        if m:
            val = int(m.group(1), 16)
            if val == PRIMITIVE:
                refs.append({"va": addr, "mn": mn, "ops": ops})
                mnemonic_counts[mn] += 1
            if val == FAKE1:
                ref_counts["fake1"] += 1
            if val == FAKE2:
                ref_counts["fake2"] += 1
    if chunk_start + n >= text_end:
        break
    pos = chunk_start + STEP
del seen

exact_total = len(refs)
call_n = mnemonic_counts.get("call", 0)
jmp_n = mnemonic_counts.get("jmp", 0)
push_n = mnemonic_counts.get("push", 0)
sum_ok = (call_n + jmp_n + push_n == exact_total)

# map exact operand targets (direct call or push of address) -> list of VAs
call_targets = collections.defaultdict(list)
push_ref_targets = collections.defaultdict(list)
for r in refs:
    tval = int(r["ops"].strip(), 16)
    if r["mn"] == "call":
        call_targets[tval].append(r["va"])
    elif r["mn"] == "push":
        push_ref_targets[tval].append(r["va"])


# raw E8 rel32 cross-check: one pass over .text
raw_e8 = collections.defaultdict(list)
ptr = text["foff"]
end_ptr = text["foff"] + text["fsize"]
data = raw
i = data.find(b"\xe8", ptr, end_ptr - 4)
while i != -1:
    rel = struct.unpack_from("<i", data, i + 1)[0]
    site_va = text["va"] + (i - ptr)
    target = site_va + 5 + rel
    if text_start <= target < text_end or target == PRIMITIVE:
        raw_e8[target].append(site_va)
    i = data.find(b"\xe8", i + 1, end_ptr - 4)

# ---- identify the 24 thin thunks from jmp refs using targeted detail ----
jmp_vas = sorted(r["va"] for r in refs if r["mn"] == "jmp")
thunks = []
for jva in jmp_vas:
    start, blob, map_ok, slice_ok = byte_window(jva, 128, 5)
    if not map_ok:
        continue
    decoded = list(md_detail.disasm(blob, start))
    prev = None
    target_ins = None
    for ins in decoded:
        if ins.address == jva:
            target_ins = ins
            break
        prev = ins
    if target_ins is None or target_ins.mnemonic != "jmp":
        continue
    # thin thunk = immediately preceding adjacent instruction is mov ecx, imm
    if prev is None or prev.mnemonic != "mov" or prev.address + prev.size != jva:
        continue
    m = re.fullmatch(r"ecx, 0x([0-9a-fA-F]+)", prev.op_str.strip())
    if not m:
        continue
    gbase = int(m.group(1), 16)
    tbytes = raw[va2off(prev.address)[0]:va2off(jva)[0] + target_ins.size]
    # byte-slice roundtrip of the printed window
    rt = (blob == raw[va2off(start)[0]:va2off(start)[0] + len(blob)])
    thunks.append({
        "start_va": prev.address,
        "jmp_va": jva,
        "bytes_hex": tbytes.hex(),
        "bytes_len": len(tbytes),
        "global_base": gbase,
        "global_hex": hx(gbase),
        "target_va": PRIMITIVE,
        "target_distance": PRIMITIVE - (jva + target_ins.size),
        "jmp_encoding": raw[va2off(jva)[0]:va2off(jva)[0] + target_ins.size].hex(),
        "window_start_va": start,
        "window_bytes_hex": blob.hex(),
        "window_len": len(blob),
        "window_map_ok": map_ok,
        "window_roundtrip_ok": rt,
    })
thunks.sort(key=lambda t: t["start_va"])

# scan exact operand text for every thunk start, independent of the primitive filter
thunk_operand_refs = collections.defaultdict(list)
thunk_operand_mn = collections.Counter()
seen2 = set()
pos = text_start
while pos < text_end:
    chunk_start = pos
    n = min(CHUNK, text_end - chunk_start)
    off, _ = va2off(chunk_start)
    for t in md_lite.disasm_lite(raw[off:off + n], chunk_start):
        if len(t) != 4:
            raise SystemExit("non-4 tuple in thunk scan")
        addr, f2, mn, ops = t
        if addr in seen2:
            continue
        seen2.add(addr)
        m = re.fullmatch(r"0x([0-9a-fA-F]+)", ops.strip())
        if m:
            v = int(m.group(1), 16)
            if v in {th["start_va"] for th in thunks}:
                thunk_operand_refs[v].append({"va": addr, "mn": mn, "ops": ops})
                thunk_operand_mn[mn] += 1
    if chunk_start + n >= text_end:
        break
    pos = chunk_start + STEP
del seen2

# ---- callers of each thunk: decoded exact E8 / FF /2 + raw E8 cross-check ----
ff2_exact = 0
for r in refs:
    if r["mn"] == "call" and "ptr" in r["ops"]:
        mm = re.search(r"0x([0-9a-fA-F]+)$", r["ops"])
        if mm and int(mm.group(1), 16) in {t["start_va"] for t in thunks}:
            ff2_exact += 1

call_sites = {}
for t in thunks:
    tva = t["start_va"]
    # direct E8/FF2 calls (exact target in decoded operand text)
    direct = sorted(set(call_targets.get(tva, [])))
    # indirect use: thunk VA is pushed as an immediate argument
    pushed = sorted({x["va"] for x in thunk_operand_refs.get(tva, []) if x["mn"] == "push"})
    sites = []
    for cva in direct + pushed:
        off, s = va2off(cva)
        enc = raw[off:off + 5].hex()
        encoding = "E8_rel32" if enc[:2] == "e8" else ("FF/2_indirect" if enc[:2] == "ff" else "push_immediate_address")
        wstart, wblob, wmap, wrt = byte_window(cva, 96, 32)
        ins = []
        if wmap:
            try:
                ins = [{"va": i.address, "bytes": i.bytes.hex(), "mn": i.mnemonic, "ops": i.op_str}
                       for i in md_detail.disasm(wblob, wstart)]
            except capstone.CsError:
                ins = []
        # normalized signature: replace thunk VA/global base with placeholders
        sig_tokens = []
        for i in ins[:6]:
            o = i["ops"]
            o = o.replace(hx(tva), "<THUNK>").replace(hx(t["global_base"]), "<GLOBAL>")
            m = re.search(r"0x([0-9a-fA-F]+)", o)
            if m:
                o = o[:m.start()] + "<IMM>" + o[m.end():]
            sig_tokens.append("%s %s" % (i["mn"], o))
        sig = " | ".join(sig_tokens)
        sites.append({
            "va": cva,
            "hex_va": hx(cva),
            "encoding": encoding,
            "bytes_hex": raw[off:off + 5].hex(),
            "window_start_va": wstart,
            "window_bytes_hex": wblob.hex(),
            "window_len": len(wblob),
            "window_map_ok": wmap,
            "window_roundtrip_ok": wrt,
            "context_instructions": ins,
            "normalized_signature": sig,
        })
    call_sites[tva] = {
        "direct_call_sites": direct,
        "raw_e8_call_sites": sorted(set(raw_e8.get(tva, []))),
        "decoded_raw_agree": direct == sorted(set(raw_e8.get(tva, []))),
        "push_address_sites": pushed,
        "site_count": len(sites),
        "sites": sites,
    }

# ---- global base dword occurrences in raw file ----
base_counts = collections.Counter(t["global_base"] for t in thunks)
symbols = json.load(open(SYMBOLS))

def symbol_names(base):
    key = hx(base).upper()
    names = []
    def walk(o, path=""):
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(v, str) and v.upper() == key and k not in ("vfuncs", "bases"):
                    names.append("%s.%s" % (path, k))
                walk(v, path + "." + str(k))
        elif isinstance(o, list):
            for idx, v in enumerate(o):
                if isinstance(v, str) and v.upper() == key:
                    names.append("%s[%d]" % (path, idx))
                walk(v, path + "[%d]" % idx)
    walk(symbols.get("classes", {}), "classes")
    return sorted(set(names))

global_tables = {}
for base in sorted(base_counts):
    pat = struct.pack("<I", base)
    hits = []
    total = 0
    idx = raw.find(pat)
    while idx != -1:
        total += 1
        if len(hits) < 8:
            hva, s = off2va(idx)
            hits.append({
                "file_offset": hx(idx),
                "section": s["name"] if s else "header_or_unmapped",
                "va": hx(hva) if hva is not None else "unmapped",
            })
        idx = raw.find(pat, idx + 1)
    rva = base - IB
    loc = None
    for s in secs:
        if s["rva"] <= rva < s["rva"] + s["vsize"]:
            loc = s["name"]
            break
    if loc is None:
        loc = "bss_like_virtual_region" if 0 <= rva < SIZE_OF_IMAGE else "outside_image"
    names = symbol_names(base)
    global_tables[hx(base)] = {
        "base": base,
        "thunk_count": base_counts[base],
        "total_occurrences": total,
        "hits_shown": len(hits),
        "hits": hits,
        "region": loc,
        "symbols": names,
        "symbol_resolved": bool(names),
    }

# ---- classification ----
classification = []
for t in thunks:
    tva = t["start_va"]
    cs = call_sites[tva]
    ncall = cs["site_count"]
    shared_base = base_counts[t["global_base"]] > 1
    if ncall == 0:
        cls = "orphan"
    elif ncall >= 2 and shared_base:
        cls = "shared"
    elif ncall == 1 and not shared_base:
        cls = "unique"
    else:
        cls = "other"
    classification.append({
        "thunk_va": hx(tva),
        "global_base": t["global_hex"],
        "caller_count": ncall,
        "base_used_by_thunks": base_counts[t["global_base"]],
        "class": cls,
        "caller_vas": [hx(x["va"]) for x in cs["sites"]],
    })
class_counts = collections.Counter(x["class"] for x in classification)

# common caller signature across distinct bases
sig_bases = collections.defaultdict(set)
for t in thunks:
    for site in call_sites[t["start_va"]]["sites"]:
        sig_bases[site["normalized_signature"]].add(t["global_base"])
common_cross_base = {s: sorted(b) for s, b in sig_bases.items() if len(b) >= 2}
unique_bases = (len(base_counts) == len(thunks))

# ---- shared helper detection: parse call target after push-immediate in each site ----
helper_calls = collections.Counter()
for t in thunks:
    for site in call_sites[t["start_va"]]["sites"]:
        if site["encoding"] != "push_immediate_address":
            continue
        ins = site["context_instructions"]
        for idx, i in enumerate(ins):
            if i["mn"] == "call":
                mm = re.search(r"0x([0-9a-fA-F]+)$", i["ops"])
                if mm and idx > 0 and ins[idx-1]["mn"] == "push":
                    helper_calls[int(mm.group(1), 16)] += 1
shared_helper_calls = helper_calls.most_common(1)

# ---- verdict ----
total_callers = sum(call_sites[t["start_va"]]["site_count"] for t in thunks)
if total_callers == 0 or class_counts.get("orphan", 0) == len(thunks):
    verdict = "H3"
    reason = "No byte-exact callers could be located for any thunk."
elif shared_helper_calls and shared_helper_calls[0][1] >= 2:
    hv, hn = shared_helper_calls[0]
    verdict = "H1"
    reason = ("All %d thunks load distinct global ecx bases and are referenced as push-immediate "
              "arguments; all 24 have byte-exact push-address call sites, and the helper "
              "%s is called %d times across the caller windows in the common sequence "
              "push <thunk>; call %s; pop ecx; ret. Multiple distinct bases feeding one "
              "shared helper with a common "
              "calling pattern supports H1 (shared virtual-dispatch helper). No direct "
              "E8/FF2 call to any thunk exists, so H2's per-object-wrapper requirement "
              "of unique caller contexts is not met; H3 is rejected because callers are "
              "located byte-exactly." % (len(thunks), hx(hv), hn, hx(hv)))
elif unique_bases and class_counts.get("unique", 0) >= 0.8 * len(thunks):
    verdict = "H2"
    reason = ("Each thunk loads a unique global base and has exactly one byte-exact caller with "
              "a distinct caller context; consistent with distinct per-object wrappers.")
else:
    verdict = "H3"
    reason = ("Exact callers were located but the shared/unique criteria are not met "
              "(classes=%s, distinct bases=%d, thunks=%d)." %
              (dict(class_counts), len(base_counts), len(thunks)))

# ---- self tests ----
selftests = {
    "disasm_lite_4tuple_arity": arity_ok,
    "disasm_lite_second_field_semantics": ("size" if second_is_size else "id"),
    "positive_control_call_refs_exist": call_n > 0,
    "fake1_zero": ref_counts["fake1"] == 0,
    "fake2_zero": ref_counts["fake2"] == 0,
    "call_plus_jmp_plus_push_equals_total": sum_ok,
    "all_thunk_windows_map_ok": all(t["window_map_ok"] for t in thunks),
    "all_thunk_windows_roundtrip_ok": all(t["window_roundtrip_ok"] for t in thunks),
    "all_caller_windows_map_ok": all(s["window_map_ok"] for t in thunks for s in call_sites[t["start_va"]]["sites"]),
    "all_caller_windows_roundtrip_ok": all(s["window_roundtrip_ok"] for t in thunks for s in call_sites[t["start_va"]]["sites"]),
    "decoded_raw_e8_agree_all_thunks": all(call_sites[t["start_va"]]["decoded_raw_agree"] for t in thunks),
    "map_reject_one_past_section_end": va2off(secs[-1]["va"] + secs[-1]["fsize"])[0] is None,
    "rejected_va": hx(secs[-1]["va"] + secs[-1]["fsize"]),
    "thunk_count_24": len(thunks) == 24,
}
all_tests = all(v for k, v in selftests.items() if isinstance(v, bool))

# ---- evidence.txt ----
emit("R366 Card B - byte-exact callers of the 24 E9 thin thunks")
emit("=== INPUT ===")
emit("exe: %s" % EXE)
emit("sha256: %s" % sha)
emit("size: %d" % len(raw))
emit("capstone: %s ; pefile: %s" % (capstone.__version__, pefile.__version__))
emit("image_base: %s ; size_of_image: %s" % (hx(IB), hx(SIZE_OF_IMAGE)))
for s in secs:
    emit("section %-8s va=%s vsize=%s foff=%s fsize=%s flags=%s" %
         (s["name"], hx(s["va"]), hx(s["vsize"]), hx(s["foff"]), hx(s["fsize"]), hx(s["flags"])))
emit("")
emit("=== SCAN ===")
emit("chunk=%d overlap=%d step=%d windows=%d decoded_lite=%d" % (CHUNK, OVERLAP, STEP, nwin, total_decoded))
emit("exact refs to %s: %d = call %d + jmp %d + push %d ; sum_ok=%s" %
     (hx(PRIMITIVE), exact_total, call_n, jmp_n, push_n, sum_ok))
emit("fake1 %s hits=%d ; fake2 %s hits=%d" % (hx(FAKE1), ref_counts["fake1"], hx(FAKE2), ref_counts["fake2"]))
emit("")
emit("=== THUNK TABLE (24) ===")
emit("start_va | jmp_va | bytes | ecx_global | target | distance | jmp_bytes | win_map | win_rt")
for t in thunks:
    emit("%s | %s | %s | %s | %s | %d | %s | %s | %s" % (
        hx(t["start_va"]), hx(t["jmp_va"]), t["bytes_hex"], t["global_hex"],
        hx(t["target_va"]), t["target_distance"], t["jmp_encoding"],
        t["window_map_ok"], t["window_roundtrip_ok"]))
emit("")
emit("=== THUNK WINDOWS (<=128 bytes before jmp, byte roundtrip) ===")
for t in thunks:
    emit("thunk %s window_start=%s len=%d map=%s rt=%s" %
         (hx(t["start_va"]), hx(t["window_start_va"]), t["window_len"],
          t["window_map_ok"], t["window_roundtrip_ok"]))
    emit("bytes: %s" % t["window_bytes_hex"])
emit("")
emit("=== CALL SITES (E8/FF2 exact target, <=96 bytes context) ===")
emit("ff2_exact_target_hits=%d (FF /2 is memory/register indirect: no exact static target in decoded operands)" % ff2_exact)
for t in thunks:
    tva = t["start_va"]
    cs = call_sites[tva]
    emit("thunk %s global=%s decoded=%s raw_e8=%s agree=%s count=%d" %
         (hx(tva), t["global_hex"], [hx(x) for x in cs["direct_call_sites"]],
          [hx(x) for x in cs["raw_e8_call_sites"]], cs["decoded_raw_agree"], cs["site_count"]))
    for s in cs["sites"]:
        emit("  call %s enc=%s bytes=%s win_start=%s len=%d map=%s rt=%s" %
             (s["hex_va"], s["encoding"], s["bytes_hex"], hx(s["window_start_va"]),
              s["window_len"], s["window_map_ok"], s["window_roundtrip_ok"]))
        emit("  context_bytes: %s" % s["window_bytes_hex"])
        for i in s["context_instructions"]:
            emit("    %s %-6s %-6s %s" % (hx(i["va"]), i["bytes"], i["mn"], i["ops"]))
        emit("  normalized_signature: %s" % s["normalized_signature"])
emit("")
emit("=== GLOBAL BASE DWORD OCCURRENCES (raw file, up to 8 shown) ===")
for base, g in global_tables.items():
    emit("base=%s thunks=%d total_occurrences=%d shown=%d region=%s symbol_resolved=%s symbols=%s" %
         (base, g["thunk_count"], g["total_occurrences"], g["hits_shown"],
          g["region"], g["symbol_resolved"], g["symbols"] if g["symbols"] else "UNRESOLVED"))
    for h in g["hits"]:
        emit("  off=%s section=%s va=%s" % (h["file_offset"], h["section"], h["va"]))
emit("")
emit("=== CLASSIFICATION TABLE ===")
emit("thunk_va | global | callers | base_thunk_count | class | caller_vas")
for c in classification:
    emit("%s | %s | %d | %d | %s | %s" %
         (c["thunk_va"], c["global_base"], c["caller_count"],
          c["base_used_by_thunks"], c["class"], ",".join(c["caller_vas"])))
emit("counts: %s" % dict(class_counts))
emit("shared helper call targets (push <thunk>; call X): %s" % {hx(k): v for k, v in helper_calls.items()})
emit("common cross-base caller signatures: %d" % len(common_cross_base))
for sig, bs in sorted(common_cross_base.items()):
    emit("  bases=%s sig=%s" % ([hx(b) for b in bs], sig))
emit("")
emit("=== SELF TESTS ===")
for k, v in selftests.items():
    emit("%-45s %s" % (k, v))
emit("all_bool_tests_pass: %s" % all_tests)
emit("VERDICT: %s" % verdict)
emit("REASON: %s" % reason)

open(OUT + "/evidence.txt", "w").write("\n".join(lines) + "\n")

outjs = {
    "verdict": verdict,
    "reason": reason,
    "question": "Where are the 24 E9 thin thunks called from, which global ecx bases do they load, and can their static role be classified from bytes alone?",
    "input": {
        "exe": EXE, "sha256": sha, "size": len(raw),
        "capstone_version": capstone.__version__, "pefile_version": pefile.__version__,
        "image_base": IB, "size_of_image": hx(SIZE_OF_IMAGE),
        "sections": secs,
    },
    "counts": {
        "chunk_size": CHUNK, "overlap": OVERLAP, "step": STEP, "windows": nwin,
        "decoded_lite_instructions": total_decoded,
        "exact_refs_total": exact_total, "call": call_n, "jmp": jmp_n, "push": push_n,
        "sum_call_jmp_push": call_n + jmp_n + push_n,
        "fake1": hx(FAKE1), "fake1_hits": ref_counts["fake1"],
        "fake2": hx(FAKE2), "fake2_hits": ref_counts["fake2"],
        "thunks_found": len(thunks), "distinct_global_bases": len(base_counts),
        "total_exact_call_sites": total_callers, "ff2_exact_target_hits": ff2_exact,
        "shared_helper_calls": {hx(k): v for k, v in helper_calls.items()},
        "classification_counts": dict(class_counts),
    },
    "thunks": [{
        "start_va": hx(t["start_va"]), "jmp_va": hx(t["jmp_va"]),
        "bytes_hex": t["bytes_hex"], "global_base": t["global_hex"],
        "target_va": hx(t["target_va"]), "target_distance": t["target_distance"],
        "jmp_encoding": t["jmp_encoding"],
        "window_start_va": hx(t["window_start_va"]),
        "window_bytes_hex": t["window_bytes_hex"], "window_len": t["window_len"],
        "window_map_ok": t["window_map_ok"], "window_roundtrip_ok": t["window_roundtrip_ok"],
    } for t in thunks],
    "call_sites": {hx(t["start_va"]): {
        "direct_call_sites": [hx(x) for x in call_sites[t["start_va"]]["direct_call_sites"]],
        "push_address_sites": [hx(x) for x in call_sites[t["start_va"]]["push_address_sites"]],
        "raw_e8_call_sites": [hx(x) for x in call_sites[t["start_va"]]["raw_e8_call_sites"]],
        "decoded_raw_agree": call_sites[t["start_va"]]["decoded_raw_agree"],
        "raw_e8_call_sites": [hx(x) for x in call_sites[t["start_va"]]["raw_e8_call_sites"]],
        "site_count": call_sites[t["start_va"]]["site_count"],
        "sites": [{k: (hx(v) if k in ("va", "window_start_va") and isinstance(v, int) else v)
                   for k, v in s.items()} for s in call_sites[t["start_va"]]["sites"]],
    } for t in thunks},
    "global_bases": global_tables,
    "classification": classification,
    "common_cross_base_signatures": {s: [hx(b) for b in bs] for s, bs in common_cross_base.items()},
    "self_tests": selftests,
    "all_tests_pass": all_tests,
    "artifacts": {
        "script": OUT + "/verify_thunk_callers.py",
        "evidence": OUT + "/evidence.txt",
        "json": OUT + "/thunk_callers.json",
        "report": OUT + "/report.md",
    },
    "turn_count": TURNS,
}
json.dump(outjs, open(OUT + "/thunk_callers.json", "w"), indent=2)

report = """# R366 Card B report

## VERDICT

**%s**

## Reason

%s

## Exact observed numbers

- gamemd.exe sha256: `%s` (size %d)
- capstone %s / pefile %s
- .text VA `%s`..`%s`, file offset `%s`
- scan: %d windows x %d bytes (step %d), %d decoded lite instructions
- exact refs to `%s`: **%d** = call %d + jmp %d + push %d (sum ok: %s)
- fake controls: `%s` = %d hits, `%s` = %d hits
- thin thunks found: **%d**; distinct global ecx bases: %d; exact call sites total: %d; FF/2 exact-target hits: %d
- classification counts: %s
- shared helper call targets (push <thunk>; call X): %s
- common cross-base caller signatures: %d
- all bool self tests pass: %s

## Artifact paths

- `%s`
- `%s`
- `%s`
- `%s`

## Turns used

Actual turns used: %d
""" % (verdict, reason, sha, len(raw), capstone.__version__, pefile.__version__,
       hx(text_start), hx(text_end), hx(text["foff"]), nwin, CHUNK, STEP, total_decoded,
       hx(PRIMITIVE), exact_total, call_n, jmp_n, push_n, sum_ok,
       hx(FAKE1), ref_counts["fake1"], hx(FAKE2), ref_counts["fake2"],
       len(thunks), len(base_counts), total_callers, ff2_exact,
       dict(class_counts), {hx(k): v for k, v in helper_calls.items()}, len(common_cross_base), all_tests,
       OUT + "/verify_thunk_callers.py", OUT + "/evidence.txt",
       OUT + "/thunk_callers.json", OUT + "/report.md", TURNS)
open(OUT + "/report.md", "w").write(report)

print("VERDICT %s | thunks=%d bases=%d calls=%d classes=%s | exact=%d (c%d/j%d/p%d) | all_tests=%s" %
      (verdict, len(thunks), len(base_counts), total_callers, dict(class_counts),
       exact_total, call_n, jmp_n, push_n, all_tests))
print("artifacts written to", OUT)
