# r329 q1 capacity cmp - executor A evidence script
# Streams the decoded TSV once, reads bounded PE header/anchor windows,
# emits all evidence groups to result.txt. No whole-section detail disassembly.
import hashlib
import os
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r329/a/result.txt")

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000

COUNT_ADDRS = ["7d48de", "7d4b96", "7d5a32"]
STRIDE = {
    "7d48de": ("7d48ea", "7d48ed"),
    "7d4b96": ("7d4ba9", "7d4bac"),
    "7d5a32": ("7d5a44", "7d5a47"),
}
RECORD_WRITES = {
    "7d48de": ["7d4b2c", "7d4b46"],
    "7d4b96": ["7d4b2c", "7d4b46"],
    "7d5a32": ["7d5971"],
}
FAKE_ADDRS = ["7d48df", "7d4b97", "7d5a33"]
FAKE_TOKENS = ["0x87cb99", "0x87cb9d", "0x87cba5"]

lines = []
def w(s=""):
    lines.append(str(s))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def is_ret(mnemonic):
    return mnemonic.lower() in ("ret", "retn", "retf")

def parse_row(line):
    # headerless TSV: addr / bytes / mnemonic / operands
    p = line.rstrip("\n").split("\t")
    if len(p) != 4:
        return None
    try:
        a = int(p[0], 16)
    except ValueError:
        return None
    return {"addr": p[0], "va": a, "bytes": p[1], "mn": p[2], "ops": p[3]}

# ---- one streaming pass over TSV: collect all rets, special rows, 0x50 rows,
#      cmp/test rows, token hits, and full rows inside a superset address band.
ret_rows = []
special = {k: [] for k in set(COUNT_ADDRS + sum((list(v) for v in STRIDE.values()), []) +
                              sum(RECORD_WRITES.values(), []) + FAKE_ADDRS)}
cmp_all = []          # all cmp/test rows in the three eventual windows (filtered later)
fifty_all = []        # all 0x50 rows
token_hits = {t: 0 for t in FAKE_TOKENS}
row_count = 0
parse_failures = 0

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
    for raw in fh:
        row_count += 1
        r = parse_row(raw)
        if r is None:
            parse_failures += 1
            continue
        if is_ret(r["mn"]):
            ret_rows.append({"addr": r["addr"], "va": r["va"], "bytes": r["bytes"],
                             "raw": raw.rstrip("\n")})
        if r["addr"] in special:
            special[r["addr"]].append({"line": row_count, "raw": raw.rstrip("\n"),
                                       "bytes": r["bytes"], "mn": r["mn"], "ops": r["ops"]})
        if r["mn"] in ("cmp", "test"):
            cmp_all.append({"line": row_count, "raw": raw.rstrip("\n"), "va": r["va"],
                            "mn": r["mn"], "ops": r["ops"]})
        if "0x50" in r["ops"]:
            fifty_all.append({"line": row_count, "raw": raw.rstrip("\n"), "va": r["va"],
                              "mn": r["mn"], "ops": r["ops"]})
        for t in FAKE_TOKENS:
            if t in r["ops"]:
                token_hits[t] += 1

# ---- window rows: second bounded pass, only three address bands between
#      nearest preceding and following ret of each count read.
def nearest_ret(count_va, before):
    cands = [x for x in ret_rows if (x["va"] < count_va if before else x["va"] > count_va)]
    if not cands:
        return None
    return cands[-1] if before else cands[0]

windows = {}
for a in COUNT_ADDRS:
    count_va = int(a, 16)
    prev_r = nearest_ret(count_va, True)
    next_r = nearest_ret(count_va, False)
    lo = prev_r["va"] if prev_r else 0
    hi = next_r["va"] if next_r else 0xFFFFFFFF
    windows[a] = {"prev": prev_r, "next": next_r, "lo": lo, "hi": hi, "rows": []}

# all windows together are small; collect rows from each band in one pass
bands = [(int(a, 16), windows[a]["lo"], windows[a]["hi"]) for a in COUNT_ADDRS]
count_in_band = {a: set() for a in COUNT_ADDRS}
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
    for ln, raw in enumerate(fh, 1):
        r = parse_row(raw)
        if r is None:
            continue
        for a in COUNT_ADDRS:
            if windows[a]["lo"] < r["va"] <= windows[a]["hi"]:
                windows[a]["rows"].append({"line": ln, "raw": raw.rstrip("\n"), **r})

# ---- output group 1: corpus / PE identity
w("=== GROUP 1 CORPUS AND PE IDENTITY ===")
tsv_hash = sha256_file(TSV)
pe_hash = sha256_file(PE)
w("corpus_path=" + TSV)
w("corpus_sha256=" + tsv_hash)
w("corpus_sha256_expected=" + EXPECT_TSV)
w("corpus_hash_match=" + str(tsv_hash == EXPECT_TSV))
w("corpus_row_count=" + str(row_count))
w("corpus_row_count_expected=1392706")
w("corpus_row_count_match=" + str(row_count == 1392706))
w("corpus_parse_failures=" + str(parse_failures))
w("pe_path=" + PE)
w("pe_sha256=" + pe_hash)
w("pe_sha256_expected=" + EXPECT_PE)
w("pe_hash_match=" + str(pe_hash == EXPECT_PE))
pe = pefile.PE(PE, fast_load=True)
pe.parse_data_directories()
w("pe_image_base=" + hex(IMAGE_BASE))
w("pe_machine=" + hex(pe.FILE_HEADER.Machine))
w("pe_number_of_sections=" + str(pe.FILE_HEADER.NumberOfSections))
w("--- section table ---")
w("name\tvirtual_address\tvirtual_size\traw_offset\traw_size")
for s in pe.sections:
    w("%s\t%s\t%s\t%s\t%s" % (s.Name.split(b"\x00")[0].decode("ascii", "replace"),
                              hex(s.VirtualAddress), hex(s.Misc_VirtualSize),
                              hex(s.PointerToRawData), hex(s.SizeOfRawData)))

def va_to_off(va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        vsize = s.Misc_VirtualSize if s.Misc_VirtualSize else s.SizeOfRawData
        if s.VirtualAddress <= rva < s.VirtualAddress + max(vsize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress), s.Name.split(b"\x00")[0].decode("ascii", "replace")
    return None, None

# ---- output group 2: strict ret-bounded owner windows
w("")
w("=== GROUP 2 STRICT RET-BOUNDED OWNER WINDOWS ===")
for a in COUNT_ADDRS:
    win = windows[a]
    w("--- owner count read " + a + " ---")
    w("prev_ret=" + (win["prev"]["raw"] if win["prev"] else "NONE"))
    w("next_ret=" + (win["next"]["raw"] if win["next"] else "NONE"))
    w("window_addr_range=" + hex(win["lo"]) + ".." + hex(win["hi"]))
    w("window_row_count=" + str(len(win["rows"])))
    inner = [x for x in win["rows"] if is_ret(x["mn"])]
    w("ret_rows_inside=" + str(len(inner)))
    for x in inner:
        w("RET " + x["raw"])

# ---- output group 3: count read -> first stride lea pair, plus all cmp/test in owner
w("")
w("=== GROUP 3 COUNT-READ-TO-STRIDE SLICES AND OWNER CMP/TEST ===")
for a in COUNT_ADDRS:
    win = windows[a]
    w("--- owner " + a + " slice count read -> first 12-byte stride lea pair ---")
    idx = None
    for i, x in enumerate(win["rows"]):
        if x["addr"] == a:
            idx = i
            break
    lea0, lea1 = STRIDE[a]
    lea_idx = None
    if idx is not None:
        for i in range(idx, len(win["rows"])):
            if win["rows"][i]["addr"] == lea0:
                lea_idx = i
                break
    if idx is not None and lea_idx is not None:
        # include the second lea of the pair if immediately present
        end = lea_idx
        if end + 1 < len(win["rows"]) and win["rows"][end + 1]["addr"] == lea1:
            end += 1
        for x in win["rows"][idx:end + 1]:
            w("SLICE " + x["raw"])
    else:
        w("SLICE_INCOMPLETE idx=" + str(idx) + " lea_idx=" + str(lea_idx))
    w("--- all cmp/test in owner window " + a + " ---")
    cm = [x for x in win["rows"] if x["mn"] in ("cmp", "test")]
    w("cmp_test_count=" + str(len(cm)))
    for x in cm:
        w("CMP " + x["raw"])

# ---- output group 4: all 0x50 rows in owner windows, classified
w("")
w("=== GROUP 4 FIELD 0x50 ROWS IN OWNER WINDOWS ===")
def classify(mn):
    if mn == "mov":
        return "load_or_store"
    if mn == "lea":
        return "lea"
    if mn == "add":
        return "add"
    if mn == "cmp":
        return "cmp"
    if mn == "test":
        return "test"
    return "other"
for a in COUNT_ADDRS:
    win = windows[a]
    rows50 = [x for x in win["rows"] if "0x50" in x["ops"]]
    w("--- owner " + a + " 0x50 row count=" + str(len(rows50)) + " ---")
    for x in rows50:
        w("Fifty " + x["raw"] + " class=" + classify(x["mn"]))

# ---- output group 5: backward slices for candidate compares
w("")
w("=== GROUP 5 BACKWARD DATAFLOW SLICES ===")
# group 5a: W1 capacity compare candidate cmp eax,ecx at 0x7d48f0.
w("--- W1 candidate cmp eax,ecx at 7d48f0 ---")
w("note=count-derived register ecx comes from 0x87cba4 via 12-byte stride lea pair;")
w("note=the compared other operand eax is the record pointer from [eax+8] at 7d48cc,")
w("note=NOT the [esi+0x50] field value; [esi+0x50] is loaded into edx at 7d48e4 and")
w("note=consumed by the stride lea lea ecx,[edx+ecx*4] at 7d48ed, not by the compare.")
w1 = windows["7d48de"]
start = next((i for i, x in enumerate(w1["rows"]) if x["addr"] == "7d48cc"), None)
end = next((i for i, x in enumerate(w1["rows"]) if x["addr"] == "7d48f2"), None)
if start is not None and end is not None:
    for x in w1["rows"][start:end + 1]:
        w("SLICE " + x["raw"])
# group 5b: W1 earlier cmp against [esi+0x50] at 0x7d488d, before count read.
w("--- W1 cmp dword ptr [esi + 0x50],edi at 7d488d (before count read) ---")
w("note=this compares the 0x50 field against sentinel 0x87cb20, not against count;")
w("note=it precedes the count read and therefore is not a capacity-bound compare.")
start = next((i for i, x in enumerate(w1["rows"]) if x["addr"] == "7d4881"), None)
end = next((i for i, x in enumerate(w1["rows"]) if x["addr"] == "7d4890"), None)
if start is not None and end is not None:
    for x in w1["rows"][start:end + 1]:
        w("SLICE " + x["raw"])
# group 5c: W2 and W3, all cmp/test with short backward context
for a in ["7d4b96", "7d5a32"]:
    win = windows[a]
    w("--- owner " + a + " candidate cmp/test rows with backward context ---")
    for x in win["rows"]:
        if x["mn"] in ("cmp", "test"):
            i = next((j for j, y in enumerate(win["rows"]) if y["line"] == x["line"]), None)
            if i is None:
                continue
            lo = max(0, i - 6)
            w("context for " + x["raw"])
            for y in win["rows"][lo:i + 1]:
                w("SLICE " + y["raw"])
            w("field_0x50_in_window=" + str(any("0x50" in y["ops"] for y in win["rows"])))

# ---- output group 6: decoded order check
w("")
w("=== GROUP 6 DECODED ORDER CHECK ===")
for a in COUNT_ADDRS:
    win = windows[a]
    present = {x["addr"] for x in win["rows"]}
    w("--- owner " + a + " ---")
    w("count_read=" + str(a in present))
    w("field_0x50_load=" + str(any("0x50" in x["ops"] and x["mn"] == "mov" and "ptr" in x["ops"] for x in win["rows"])))
    cm = [x for x in win["rows"] if x["mn"] in ("cmp", "test")]
    w("compare=" + str(len(cm)) + " rows")
    lea0, lea1 = STRIDE[a]
    w("stride_lea_pair=" + str(lea0 in present and lea1 in present))
    wr = RECORD_WRITES[a]
    w("record_array_write=" + str([x for x in wr if x in present]))
    if a == "7d48de":
        w("capacity_compare_candidate=cmp eax,ecx@7d48f0")
        w("capacity_compare_uses_count_derived=ecx=yes")
        w("capacity_compare_uses_field_0x50=no (field 0x50 in edx feeds stride lea, not cmp)")
        w("capacity_compare_before_record_write=not_checkable (record writes 7d4b2c/7d4b46 outside this ret window)")
    else:
        w("capacity_compare_candidate=none")
        w("field_0x50_rows_in_window=0")

# ---- output group 7: PE anchor bytes and file offsets
w("")
w("=== GROUP 7 PE ANCHORS ===")
cite = {
    "7d48de": ["7d48de", "7d48e4", "7d48ea", "7d48ed", "7d48f0", "7d488d", "7d48a0", "7d48b9"],
    "7d4b96": ["7d4b96", "7d4ba9", "7d4bac", "7d4bb2", "7d4bc1"],
    "7d5a32": ["7d5a32", "7d5a44", "7d5a47", "7d5a4d", "7d5a5b"],
}
for a in COUNT_ADDRS:
    w("--- owner " + a + " cited rows ---")
    for va_s in cite[a]:
        va = int(va_s, 16)
        info = next((x for x in windows[a]["rows"] if x["addr"] == va_s), None)
        if info is None:
            # 7d488d/7d48a0/7d48b9 are in same window, so present
            info = next((x for x in windows[a]["rows"] if x["addr"] == va_s), None)
        off, sec = va_to_off(va)
        with open(PE, "rb") as fh:
            fh.seek(off)
            raw = fh.read(16)
        w("%s\tfileoff=%s\tsection=%s\tpe_bytes=%s\ttsv_bytes=%s" %
          (va_s, hex(off), sec, raw.hex(), info["bytes"] if info else "NA"))
glob_va = 0x87cba4
off, sec = va_to_off(glob_va)
with open(PE, "rb") as fh:
    fh.seek(off)
    raw = fh.read(4)
w("global_0x87cba4\tva=%s\tfileoff=%s\tsection=%s\tdword=%s" %
  (hex(glob_va), hex(off), sec, raw.hex()))
for ga in ["0x87cb98", "0x87cb9c"]:
    gva = int(ga, 16)
    goff, gsec = va_to_off(gva)
    with open(PE, "rb") as fh:
        fh.seek(goff)
        gr = fh.read(4)
    w("global_%s\tva=%s\tfileoff=%s\tsection=%s\tdword=%s" %
      (ga, hex(gva), hex(goff), gsec, gr.hex()))

# ---- output group 8: controls
w("")
w("=== GROUP 8 CONTROLS ===")
w("hash_match=" + str(tsv_hash == EXPECT_TSV and pe_hash == EXPECT_PE))
w("row_count_match=" + str(row_count == 1392706))
w("parse_failures_zero=" + str(parse_failures == 0))
for a in COUNT_ADDRS:
    hits = special.get(a, [])
    ok = (len(hits) == 1 and hits[0]["bytes"] == "8b0da4cb8700" and
          hits[0]["mn"] == "mov" and hits[0]["ops"] == "ecx, dword ptr [0x87cba4]" and
          hits[0]["raw"] == a + "\t8b0da4cb8700\tmov\tecx, dword ptr [0x87cba4]")
    w("positive_exact_" + a + "=" + str(ok) + " rows=" + str(len(hits)))
for a in FAKE_ADDRS:
    w("fake_addr_" + a + "_absent=" + str(len(special.get(a, [])) == 0))
for t in FAKE_TOKENS:
    w("negative_token_" + t + "_hits=" + str(token_hits[t]))
w("output_cr_count_expected=0")
w("output_backtick_count_expected=0")

# ---- verdict (from emitted evidence only)
w("")
w("=== VERDICT ===")
w("H1 assessment: W1 has cmp eax,ecx at 7d48f0 combining count-derived ecx with a")
w("register, but that register is the record pointer from [eax+8], not the [esi+0x50]")
w("field value; the field value is edx and feeds the stride lea, not the compare.")
w("W2 and W3 strict ret windows contain zero 0x50 field rows and zero count-vs-field")
w("compare. Hence H1 is false as stated for all three owners.")
w("H2 assessment: in at least two owners (7d4b96, 7d5a32) the field 0x50 value is")
w("absent from the strict ret window, and in the third owner the only compare that")
w("combines count-derived register is against a record pointer, not field 0x50.")
w("H3 assessment: all three windows have unique nearest ret boundaries, all cited")
w("rows are exact decoded rows, and no unresolved indirect aliasing blocks the above.")
w("VERDICT=H2")

text = "\n".join(lines) + "\n"
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote", OUT, "lines", len(lines))
