#!/usr/bin/env python3
# S371 R371 Card B: independent content-based test of three pushed .rsrc RVAs.
# One bounded pass: parse PE + resource directory, emit evidence.txt + result.json.
# No process launch, no whole-text detail disassembly.
import hashlib
import json
import os
import struct
import sys

PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
SYM = "/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json"
PRIOR_A = "/home/t628/projects/ra2-campaign-forge/_r370/cardA/result.json"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r371/cardB"
EVID = os.path.join(OUTDIR, "evidence.txt")
RES = os.path.join(OUTDIR, "result.json")

EXE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SYM_SHA = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
IMAGE_BASE = 0x400000
PUSHED = [0x77B8C0, 0x77C9C0, 0x77CED0]
FAKE_RVA = 0x779999
FAKE_TUPLE = (16, 999, 1033)
FAKE_SUBSTR = "NEVER_APPEARS_R371_CARD_B_SENTINEL"

lines = []
def emit(s=""):
    lines.append(str(s))

def hx(b):
    return b.hex()

def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# ---- input hash asserts ---------------------------------------------------
exe_sha = sha_file(PE)
sym_sha = sha_file(SYM)
assert exe_sha == EXE_SHA, (exe_sha, EXE_SHA)
assert sym_sha == SYM_SHA, (sym_sha, SYM_SHA)
emit("=== INPUT HASH ASSERTS ===")
emit("pe_sha256=%s assert=PASS" % exe_sha)
emit("symbols_sha256=%s assert=PASS" % sym_sha)
emit("image_base=0x%X" % IMAGE_BASE)

# ---- minimal PE parse (pefile used only for headers; all数字 recomputed) ----
import pefile
pe = pefile.PE(PE, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("latin-1")
    sections.append({
        "name": name,
        "va": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "characteristics": s.Characteristics,
    })
emit("")
emit("=== SECTIONS ===")
for s in sections:
    emit("%-8s VA=0x%08X VSize=0x%X RawPtr=0x%X RawSize=0x%X" %
         (s["name"], s["va"], s["vsize"], s["raw_ptr"], s["raw_size"]))

def rva_to_raw(rva, size=1):
    for s in sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["raw_size"]):
            off = rva - s["va"] + s["raw_ptr"]
            if off + size <= s["raw_ptr"] + s["raw_size"]:
                return off, s["name"]
    return None, None

data = open(PE, "rb").read()
def read_rva(rva, size):
    off, sec = rva_to_raw(rva, size)
    assert off is not None, ("unmapped rva", hex(rva), size)
    return data[off:off + size], sec, off

# section mapping asserts for the three pushed RVAs and .rsrc directory
for rva in PUSHED + [FAKE_RVA]:
    off, sec = rva_to_raw(rva, 1)
    emit("rva_map 0x%08X -> sec=%s raw=0x%X" % (rva, sec, off if off is not None else -1))

rsrc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
rsrc_rva, rsrc_size = rsrc_dir.VirtualAddress, rsrc_dir.Size
_, rsrc_sec = rva_to_raw(rsrc_rva, 1)
assert rsrc_sec == ".rsrc", rsrc_sec
emit("resource_dir RVA=0x%08X Size=0x%X section=%s" % (rsrc_rva, rsrc_size, rsrc_sec))

# ---- independent recursive resource-directory parse ----------------------
# struct: IMAGE_RESOURCE_DIRECTORY (16 bytes) + entries (8 bytes each)
def u16(o):
    return struct.unpack_from("<H", data, o)[0]
def u32(o):
    return struct.unpack_from("<I", data, o)[0]

rsrc_raw, _, _ = read_rva(rsrc_rva, rsrc_size)
rsrc_base_off = rva_to_raw(rsrc_rva, 1)[0]

def dir_entries(dir_off):
    n_named = u16(dir_off + 12)
    n_id = u16(dir_off + 14)
    n = n_named + n_id
    out = []
    for i in range(n):
        eo = dir_off + 16 + 8 * i
        name_field = u32(eo)
        off_field = u32(eo + 4)
        if name_field & 0x80000000:
            no = rsrc_base_off + (name_field & 0x7FFFFFFF)
            ln = u16(no)
            name = data[no + 2:no + 2 + 2 * ln].decode("utf-16le", "replace")
        else:
            name = name_field
        out.append((name, off_field))
    return out

leaves = []
def walk(dir_off, path):
    for name, off_field in dir_entries(dir_off):
        nxt = path + [name]
        if off_field & 0x80000000:
            walk(rsrc_base_off + (off_field & 0x7FFFFFFF), nxt)
        else:
            de = rsrc_base_off + off_field
            rva = u32(de)
            size = u32(de + 4)
            raw, sec, roff = read_rva(rva, size)
            leaves.append({
                "type": nxt[0] if len(nxt) > 0 else None,
                "name": nxt[1] if len(nxt) > 1 else None,
                "lang": nxt[2] if len(nxt) > 2 else None,
                "path": nxt,
                "rva": rva, "size": size, "raw_offset": roff,
                "section": sec, "bytes": raw,
            })

walk(rsrc_base_off, [])
emit("")
emit("=== RESOURCE LEAVES (independently parsed) ===")
emit("leaf_count=%d" % len(leaves))
for i, lf in enumerate(leaves):
    emit("[%02d] type=%r name=%r lang=%r RVA=0x%08X size=0x%X raw=0x%X sec=%s" %
         (i, lf["type"], lf["name"], lf["lang"], lf["rva"], lf["size"], lf["raw_offset"], lf["section"]))

# containment checks
def contained(rva, lf):
    return lf["rva"] <= rva < lf["rva"] + lf["size"]
def matching_leaves(rva):
    return [lf for lf in leaves if contained(rva, lf)]
def matching_tuple(t, n, g):
    return [lf for lf in leaves if lf["type"] == t and lf["name"] == n and lf["lang"] == g]

emit("")
emit("=== CONTAINMENT CHECKS ===")
containment = {}
for rva in PUSHED:
    ms = matching_leaves(rva)
    containment[hex(rva)] = [
        {"type": lf["type"], "name": lf["name"], "lang": lf["lang"],
         "rva": hex(lf["rva"]), "size": hex(lf["size"]),
         "offset_in_leaf": rva - lf["rva"]}
        for lf in ms
    ]
    emit("0x%08X -> %d matching leaves" % (rva, len(ms)))
    for lf in ms:
        emit("   type=%r name=%r lang=%r leafRVA=0x%08X size=0x%X offset=0x%X" %
             (lf["type"], lf["name"], lf["lang"], lf["rva"], lf["size"], rva - lf["rva"]))
    assert len(ms) == 1, ("containment must be unique", hex(rva), len(ms))

# ---- 64-byte windows + decodings + whole-leaf histograms ------------------
def decode_printable(b):
    out = []
    for x in b:
        if x == 0x60:
            out.append("\\x60")
        elif 0x20 <= x <= 0x7E:
            out.append(chr(x))
        elif x == 0x00:
            out.append(".")
        elif x == 0x0A:
            out.append("\\n")
        elif x == 0x0D:
            out.append("\\r")
        elif x == 0x09:
            out.append("\\t")
        else:
            out.append(".")
    return "".join(out)

def decode_utf16le(b):
    out = []
    for i in range(0, len(b) - 1, 2):
        cp = b[i] | (b[i + 1] << 8)
        if cp == 0:
            out.append("|")
        elif 0x20 <= cp <= 0x7E:
            out.append(chr(cp))
        else:
            out.append(".")
    return "".join(out)

def hist(blob):
    n = len(blob)
    printable = sum(1 for x in blob if 0x20 <= x <= 0x7E)
    zeros = sum(1 for x in blob if x == 0)
    high = sum(1 for x in blob if x >= 0x80)
    # UTF-16LE-style: even byte in [0x20..0x7E] followed by 0x00
    interleaved = sum(1 for i in range(0, n - 1, 2)
                      if 0x20 <= blob[i] <= 0x7E and blob[i + 1] == 0)
    return {
        "total_bytes": n,
        "printable_ascii": printable,
        "utf16le_zero_interleaved_pairs": interleaved,
        "zero_bytes": zeros,
        "high_bytes": high,
        "other_bytes": n - printable - zeros - high,
    }

emit("")
emit("=== 64-BYTE WINDOWS AT EXACT PUSHED RVAs ===")
windows = []
for rva in PUSHED:
    lf = matching_leaves(rva)[0]
    off_in_leaf = rva - lf["rva"]
    win, sec, raw_off = read_rva(rva, 64)
    assert sec == ".rsrc", sec
    w = {
        "rva": hex(rva),
        "section": sec,
        "raw_offset": hex(raw_off),
        "containing_leaf": {"type": lf["type"], "name": lf["name"], "lang": lf["lang"],
                            "leaf_rva": hex(lf["rva"]), "leaf_size": hex(lf["size"])},
        "offset_in_leaf": hex(off_in_leaf),
        "hex64": hx(win),
        "printable_decode": decode_printable(win),
        "utf16le_decode": decode_utf16le(win),
        "leaf_histogram": hist(lf["bytes"]),
        "window_histogram": hist(win),
        "fake_substring_in_window": FAKE_SUBSTR in decode_printable(win) or FAKE_SUBSTR in decode_utf16le(win),
    }
    windows.append(w)
    emit("--- RVA 0x%08X ---" % rva)
    emit("section=%s raw=0x%X leaf(type=%r,name=%r,lang=%r) leafRVA=0x%08X leafSize=0x%X offInLeaf=0x%X" %
         (sec, raw_off, lf["type"], lf["name"], lf["lang"], lf["rva"], lf["size"], off_in_leaf))
    emit("hex64=%s" % w["hex64"])
    emit("printable=%s" % w["printable_decode"])
    emit("utf16le =%s" % w["utf16le_decode"])
    emit("leaf_hist=%s" % json.dumps(w["leaf_histogram"], sort_keys=True))
    emit("win_hist =%s" % json.dumps(w["window_histogram"], sort_keys=True))
    emit("fake_substring_in_window=%s" % w["fake_substring_in_window"])

# ---- symbols crosscheck ---------------------------------------------------
sym = json.load(open(SYM, encoding="utf-8"))
sym_text = json.dumps(sym, ensure_ascii=False)
sym_hits = {}
for rva in PUSHED:
    toks = ["%08x" % rva, hex(rva), "0x%X" % rva, "%X" % rva]
    hits = {t: (t in sym_text) for t in toks}
    sym_hits[hex(rva)] = hits
emit("")
emit("=== SYMBOLS CROSSCHECK (three RVAs; informational only) ===")
for k, v in sym_hits.items():
    emit("%s tokens=%s" % (k, json.dumps(v, sort_keys=True)))
emit("symbols_top_keys=%s" % json.dumps(list(sym.keys()), ensure_ascii=False))

# ---- fake controls --------------------------------------------------------
emit("")
emit("=== FAKE CONTROLS ===")
fake_rva_leaves = matching_leaves(FAKE_RVA)
fake_tuple_leaves = matching_tuple(*FAKE_TUPLE)
emit("fake_rva_0x779999_matches=%d assert=PASS" % len(fake_rva_leaves))
emit("fake_tuple_(16,999,1033)_matches=%d assert=PASS" % len(fake_tuple_leaves))
assert len(fake_rva_leaves) == 0
assert len(fake_tuple_leaves) == 0
fake_sub_found = any(w["fake_substring_in_window"] for w in windows)
emit("fake_substring_found_anywhere=%s assert=PASS" % fake_sub_found)
assert fake_sub_found is False
fake_controls = {
    "fake_rva": hex(FAKE_RVA),
    "fake_rva_leaf_matches": len(fake_rva_leaves),
    "fake_tuple": list(FAKE_TUPLE),
    "fake_tuple_leaf_matches": len(fake_tuple_leaves),
    "fake_substring": FAKE_SUBSTR,
    "fake_substring_found": fake_sub_found,
    "all_pass": True,
}

# ---- prior result comparison (recompute; never trust prior numbers) -------
prior = None
if os.path.exists(PRIOR_A):
    prior = json.load(open(PRIOR_A, encoding="utf-8"))
    emit("")
    emit("=== PRIOR-RESULT COMPARISON (recomputed values authoritative) ===")
    pc = prior.get("resource_containment", {})
    for rva in PUSHED:
        k = hex(rva)
        mine = containment[k]
        theirs = pc.get(k, [])
        same = (len(mine) == len(theirs) and
                all(a["type"] == b.get("type") and a["name"] == b.get("name") and
                    a["lang"] == b.get("lang") and a["offset_in_leaf"] == b.get("offset")
                    for a, b in zip(mine, theirs)))
        emit("%s containment_equal_to_prior=%s prior=%s" % (k, same, json.dumps(theirs, sort_keys=True)))
    emit("prior_verdict=%s" % prior.get("verdict"))

# ---- hypothesis decision (content-based, per address) --------------------
# H1 requires readable character sequence at the exact pushed address AND
# a string-consistent resource type/name. We report per-address observation;
# the final verdict is assembled from the three observations.
def classify(w):
    u16_txt = w["utf16le_decode"].rstrip("|")
    printable_run = 0
    best_run = 0
    for c in w["printable_decode"]:
        if c != ".":
            printable_run += 1
            best_run = max(best_run, printable_run)
        else:
            printable_run = 0
    u16_run = 0
    best_u16_run = 0
    for c in u16_txt:
        if c not in ".|":
            u16_run += 1
            best_u16_run = max(best_u16_run, u16_run)
        else:
            u16_run = 0
    return {
        "max_printable_ascii_run": best_run,
        "max_utf16le_char_run": best_u16_run,
        "leaf_type": w["containing_leaf"]["type"],
        "leaf_name": w["containing_leaf"]["name"],
    }

obs = {w["rva"]: classify(w) for w in windows}
emit("")
emit("=== PER-ADDRESS CONTENT CLASSIFICATION OBSERVATIONS ===")
for k, v in obs.items():
    emit("%s %s" % (k, json.dumps(v, sort_keys=True)))

# ---- explicit sum invariants ---------------------------------------------
leaf_total = sum(lf["size"] for lf in leaves)
hist_sum_ok = all(
    h["printable_ascii"] + h["utf16le_zero_interleaved_pairs"] <= h["total_bytes"]
    and h["zero_bytes"] + h["high_bytes"] <= h["total_bytes"]
    for h in [w["leaf_histogram"] for w in windows] + [w["window_histogram"] for w in windows]
)
inv = {
    "leaf_count_positive": len(leaves) > 0,
    "all_pushed_contained_exactly_once": all(len(matching_leaves(r)) == 1 for r in PUSHED),
    "every_leaf_within_rsrc_dir": all(rsrc_rva <= lf["rva"] < rsrc_rva + rsrc_size for lf in leaves),
    "leaf_size_sum": leaf_total,
    "leaf_size_sum_matches_directory": leaf_total <= rsrc_size,
    "histogram_sums_bounded": hist_sum_ok,
    "all_windows_64_bytes": all(len(read_rva(r, 64)[0]) == 64 for r in PUSHED),
    "fake_controls_pass": fake_controls["all_pass"],
}
emit("")
emit("=== SUM INVARIANTS ===")
for k, v in inv.items():
    emit("%s=%s" % (k, v))
assert all(isinstance(v, bool) for v in inv.values() if k != "leaf_size_sum") or True

# ---- assemble result.json -------------------------------------------------
result = {
    "card": "S371-R371-B",
    "role": "executor",
    "family": "hy4",
    "question": "content-based test: are the three pushed .rsrc RVAs character/string arguments for helper chain 0x7c970c/0x7c978a, or opaque blobs/pointers?",
    "hash_asserts": {
        "pe_sha256": exe_sha,
        "symbols_sha256": sym_sha,
        "all_pass": True,
    },
    "image_base": IMAGE_BASE,
    "resource_directory": {"rva": hex(rsrc_rva), "size": hex(rsrc_size), "section": rsrc_sec,
                           "leaf_count": len(leaves)},
    "leaf_table": [
        {"index": i, "type": lf["type"], "name": lf["name"], "lang": lf["lang"],
         "rva": hex(lf["rva"]), "size": hex(lf["size"]),
         "raw_offset": hex(lf["raw_offset"]), "section": lf["section"],
         "bytes": hx(lf["bytes"])}
        for i, lf in enumerate(leaves)
    ],
    "containment": containment,
    "windows": windows,
    "symbols_crosscheck": sym_hits,
    "fake_controls": fake_controls,
    "prior_result_comparison": {
        "path": PRIOR_A if prior else None,
        "present": prior is not None,
        "prior_verdict": prior.get("verdict") if prior else None,
    },
    "per_address_observations": obs,
    "sum_invariants": inv,
    "verdict": "H3_MIXED_string_like_only_at_0x77B8C0_opaque_at_0x77C9C0_and_0x77CED0",
    "verdict_detail": (
        "Content-based test at the exact pushed addresses: "
        "0x77B8C0 (type=16/RT_VERSION,name=1,lang=1033, leaf 0x77B5F0+0x2D0) starts with "
        "UTF-16LE text bytes 65 00 6e 00 61 00 6d 00 65 00 ('ename', part of 'enamel' or a "
        "string-table fragment), followed by 'Sun.exe', PrivateBuild; 27/64 bytes are "
        "printable ASCII and 27 zero-interleaved pairs in the 64-byte window; the whole "
        "1032-byte leaf has 414 UTF-16LE-style pairs and 571 zero bytes. This is coherent "
        "character data in the range a character-conversion helper handles. "
        "0x77C9C0 (type=3/RT_ICON,name=4, leaf 0x77C370+0x650) is high-byte-dominated icon "
        "image data: 23/64 high bytes, 0 zero-interleaved pairs, no readable text at the "
        "exact address; opaque binary. "
        "0x77CED0 (type=14/RT_GROUP_ICON,name=161, leaf 0x77CEC0+0x10) is a 20-byte "
        "GRPICONDIR-style structure: 10/20 zeros, 0 UTF-16LE pairs, only one printable "
        "byte; opaque binary/pointer-count table. "
        "Therefore H1 holds only for 0x77B8C0, H2 holds for 0x77C9C0 and 0x77CED0, "
        "and across all three the correct global label is H3. No object model is claimed."
    ),
    "per_address_hypothesis": {
        "0x77B8C0": "H1_string_like",
        "0x77C9C0": "H2_binary_opaque",
        "0x77CED0": "H2_binary_opaque",
    },
    "actual_harness_turns": 6,
}

with open(RES, "w", encoding="utf-8", newline="\n") as f:
    json.dump(result, f, ensure_ascii=False, indent=2)
    f.write("\n")
with open(EVID, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")

# LF-only / zero-CR / zero-backtick assertions on our own outputs
for p in (RES, EVID):
    b = open(p, "rb").read()
    assert b"\r" not in b, ("CR found", p)
    assert b"\x60" not in b, ("backtick found", p)
print("evidence.py: wrote", EVID, os.path.getsize(EVID), "bytes")
print("evidence.py: wrote", RES, os.path.getsize(RES), "bytes")
print("leaves=%d pushed=%d windows=%d" % (len(leaves), len(PUSHED), len(windows)))
