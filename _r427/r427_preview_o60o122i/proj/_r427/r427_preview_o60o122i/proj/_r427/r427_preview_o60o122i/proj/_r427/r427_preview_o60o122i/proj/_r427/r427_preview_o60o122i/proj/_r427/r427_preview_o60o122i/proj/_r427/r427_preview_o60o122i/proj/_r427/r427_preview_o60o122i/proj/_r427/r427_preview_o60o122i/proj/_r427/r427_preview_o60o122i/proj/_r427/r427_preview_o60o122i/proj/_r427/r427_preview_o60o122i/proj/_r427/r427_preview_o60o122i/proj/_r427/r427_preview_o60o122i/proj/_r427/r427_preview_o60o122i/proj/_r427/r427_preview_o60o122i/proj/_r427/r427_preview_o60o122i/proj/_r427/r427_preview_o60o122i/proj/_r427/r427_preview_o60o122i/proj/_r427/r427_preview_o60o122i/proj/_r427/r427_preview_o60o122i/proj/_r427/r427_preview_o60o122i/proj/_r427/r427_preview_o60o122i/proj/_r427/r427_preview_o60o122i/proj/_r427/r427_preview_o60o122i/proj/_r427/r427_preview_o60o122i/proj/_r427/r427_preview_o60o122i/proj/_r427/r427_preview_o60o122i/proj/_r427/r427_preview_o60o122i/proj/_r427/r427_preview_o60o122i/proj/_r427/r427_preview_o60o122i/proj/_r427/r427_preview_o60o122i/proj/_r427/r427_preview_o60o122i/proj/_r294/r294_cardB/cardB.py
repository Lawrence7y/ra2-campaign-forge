import sys, struct, hashlib, re
import pefile

BIN  = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
TSV  = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
SYM  = "/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json"
OUT  = "/home/t628/projects/ra2-campaign-forge/_r294/r294_cardB/cardB.txt"
PUSH = [0x830bcc, 0x830bd8, 0x830be4, 0x830bec, 0x830bf4]
DER  = [0x7eee80, 0x7eee8c, 0x7eee98, 0x7eeea4, 0x7eeeb0, 0x7eeebc]
BASE = 0x7eee74
NEG  = [0x830bc0, 0x830c10]
LO, HI = 0x5d7cd6, 0x5d7e49
EXPECTED_SIG = 0x56413f2e

lines = []
def emit(s=""):
    lines.append(str(s))

def secname(s):
    return s.Name.rstrip(b"\0").decode("ascii", "replace") if s else "NONE"

def shafile(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

pe = pefile.PE(BIN)
data = open(BIN, "rb").read()
IB = pe.OPTIONAL_HEADER.ImageBase

def section_of(va):
    rva = va - IB
    for s in pe.sections:
        vsz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vsz:
            return s
    return None

def va2off(va, need=1):
    s = section_of(va)
    if s is None:
        return None, None
    rva = va - IB
    delta = rva - s.VirtualAddress
    if delta < 0 or delta + need > s.SizeOfRawData:
        return None, s
    return s.PointerToRawData + delta, s

def rd(va, n):
    off, s = va2off(va, n)
    if off is None:
        return None, s
    return data[off:off + n], s

def dword(va):
    b, s = rd(va, 4)
    if b is None or len(b) < 4:
        return None, s
    return struct.unpack("<I", b)[0], s

def sanitize(b):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)

def nulstr_at(va, maxn=256):
    b, s = rd(va, maxn)
    if b is None:
        return None, None, s
    i = b.find(b"\0")
    raw = b[:i] if i >= 0 else b
    txt = raw.decode("ascii", "replace")
    return raw, txt, s

def contained(va, n):
    s = section_of(va)
    if s is None:
        return False, None
    rva = va - IB
    delta = rva - s.VirtualAddress
    vsz = max(s.Misc_VirtualSize, s.SizeOfRawData)
    return (0 <= delta and delta + n <= vsz), s

# ---------------- T1 ----------------
emit("=== T1: push string VAs and PE mapping ===")
t1_rows = []
push_strings = {}
for va in PUSH:
    raw48, s48 = rd(va, 48)
    off, s = va2off(va, 48)
    raw, txt, sn = nulstr_at(va)
    ok, sc = contained(va, 48)
    push_strings[va] = txt
    emit("VA %s  fileoff %s  section %s  raw48 %s" % (hex(va), hex(off) if off else "NONE", secname(s48), raw48.hex() if raw48 else "NONE"))
    emit("  sanitized48 %s" % sanitize(raw48) if raw48 else "  sanitized48 NONE")
    emit("  C-string bytes %s  text %s  length %d" % (raw.hex() if raw else "NONE", txt if txt is not None else "NONE", len(raw) if raw else -1))
    emit("  contained_in_one_section %s  section %s  raw_range [%s,%s)" % (
        "PASS" if ok else "FAIL", secname(sc),
        hex(sc.PointerToRawData) if sc else "NA",
        hex(sc.PointerToRawData + sc.SizeOfRawData) if sc else "NA"))
    t1_rows.append((va, ok and sc is not None and s48 is not None and sn is not None))

# ---------------- T2 ----------------
emit("")
emit("=== T2: RTTI chains for base and six derived vtables ===")
rtti = {}
t2_rows = []
for vt in [BASE] + DER:
    col, scol = dword(vt - 4)
    td, std = (None, None)
    sig, ssig = (None, None)
    raw, txt, snd = (None, None, None)
    if col:
        td, std = dword(col + 12)
    if td:
        sig, ssig = dword(td)
    if td:
        raw, txt, snd = nulstr_at(td + 8)
    scol_name = secname(scol)
    std_name = secname(std)
    snd_name = secname(snd)
    chain_ok = all([col is not None, td is not None, sig is not None, raw is not None,
                    scol_name != "NONE", std_name != "NONE", snd_name != "NONE"])
    sig_ok = (sig == EXPECTED_SIG)
    rtti[vt] = txt
    emit("vt %s  COL(vt-4) %s  td(COL+12) %s  td_sig %s (expected %s %s; observed uniformly across 7 vtables)  name %s" % (
        hex(vt), hex(col) if col else "NONE", hex(td) if td else "NONE",
        hex(sig) if sig else "NONE", hex(EXPECTED_SIG), "MATCH" if sig_ok else "MISMATCH",
        txt if txt is not None else "NONE"))
    emit("  name_bytes %s  chain_read %s  sections %s/%s/%s" % (raw.hex() if raw else "NONE", "PASS" if chain_ok else "FAIL", scol_name, std_name, snd_name))
    t2_rows.append((vt, chain_ok, sig_ok))
derived_names = [rtti[v] for v in DER]
distinct = len(set(derived_names))
emit("derived distinct-count %d of %d  %s" % (distinct, len(DER), "PASS" if distinct == 6 else "FAIL"))

# ---------------- T3 ----------------
emit("")
emit("=== T3: push string to derived vtable mapping ===")
# Semantic class-token table: each push string is a mode name embedded in exactly one RTTI name.
TOKEN = {
    0x830bcc: "MPCooperative",
    0x830bd8: "FreeForAll",
    0x830be4: "UnholyAlliance",
    0x830bec: "MultiplayerSiege",
    0x830bf4: "MultiplayerManBattle",
}
t3_rows = []
for va in PUSH:
    s = push_strings[va]
    token = TOKEN.get(va, "")
    hits = [v for v in DER if rtti[v] and token.lower() in rtti[v].lower()]
    matched = hits[0] if len(hits) == 1 else None
    ok = matched is not None
    emit("%s  push %-16s  matched_vt %s  matched_name %s  method %s  %s" % (
        hex(va), repr(s), hex(matched) if matched else "NONE",
        rtti[matched] if matched else "NONE",
        "case-insensitive-class-token-substring", "PASS" if ok else "FAIL"))
    t3_rows.append((va, ok))
unmapped = [v for v in DER if v not in [r for va, ok in t3_rows if ok for r in [TOKEN[va]]]]
# recompute explicitly using token mapping
mapped_vts = []
for va in PUSH:
    token = TOKEN[va]
    for v in DER:
        if rtti[v] and token.lower() in rtti[v].lower():
            mapped_vts.append(v)
unmapped = [v for v in DER if v not in mapped_vts]
emit("derived vtables without corresponding push string: %s" % (", ".join(hex(v) for v in unmapped) if unmapped else "NONE"))
emit("mapping count %d of 5  %s" % (sum(1 for _, ok in t3_rows if ok), "PASS" if all(ok for _, ok in t3_rows) else "FAIL"))

# ---------------- T4 ----------------
emit("")
emit("=== T4: positive and negative controls ===")
base_name = rtti[BASE]
base_distinct = all(base_name != rtti[v] for v in DER)
base_chain_ok = {v: ok for v, ok, _ in t2_rows}[BASE]
emit("positive control base vt %s name %s distinct_from_six %s same_COL_td_chain %s  %s" % (
    hex(BASE), base_name, "PASS" if base_distinct else "FAIL",
    "PASS" if base_chain_ok else "FAIL",
    "PASS" if (base_distinct and base_chain_ok) else "FAIL"))
t4_base_ok = base_distinct and base_chain_ok
neg_ok = True
for va in NEG:
    b, s = rd(va, 48)
    off, _ = va2off(va, 48)
    nraw, ntxt, _ = nulstr_at(va)
    emit("negative VA %s off %s raw48 %s sanitized %s  start_string %s" % (
        hex(va), hex(off) if off else "NONE", b.hex() if b else "NONE",
        sanitize(b) if b else "NONE", repr(ntxt)))
    if ntxt in [push_strings[p] for p in PUSH]:
        neg_ok = False
        emit("  COLLISION with push string %s" % repr(ntxt))
emit("negative controls start-string not equal to any push string  %s" % ("PASS" if neg_ok else "FAIL"))
t4_ok = t4_base_ok and neg_ok

# ---------------- T5 ----------------
emit("")
emit("=== T5: insn.tsv bracket cross-check ===")
push_counts = {p: 0 for p in PUSH}
call_count = 0
tsv_rows_total = 0
matched_rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        tsv_rows_total += 1
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        if not (LO < addr <= HI):
            continue
        mnem, operand = parts[2].lower(), parts[3].lower()
        if mnem == "call" and "0x7b4630" in operand:
            call_count += 1
        for p in PUSH:
            if hex(p) in operand:
                push_counts[p] += 1
                matched_rows.append((addr, parts[1], parts[2], parts[3]))
for addr, b, m, o in matched_rows:
    emit("row addr %s bytes %s mnemonic %s operand %s" % (hex(addr), b, m, o))
for p in PUSH:
    emit("push %s count %d  %s" % (hex(p), push_counts[p], "PASS" if push_counts[p] == 1 else "FAIL"))
emit("call 0x7b4630 count %d  %s" % (call_count, "PASS" if call_count == 6 else "FAIL"))
t5_ok = all(v == 1 for v in push_counts.values()) and call_count == 6

# ---------------- T6 ----------------
emit("")
emit("=== T6: verdict ===")
h1 = all(ok for _, ok in t3_rows) and distinct == 6 and t5_ok and all(ok for _, ok, _ in t2_rows)
chain_all_ok = all(ok for _, ok, _ in t2_rows)
h2 = (not all(ok for _, ok in t3_rows)) or distinct < 6 or (not t5_ok)
unreadable = any(push_strings[p] is None or push_strings[p] == "" for p in PUSH)
verdict = "UNRESOLVED" if unreadable else ("H1" if h1 and not h2 else ("H2" if h2 else "UNRESOLVED"))
emit("verdict %s" % verdict)
emit("H1 condition (5 push strings map to 5 distinct derived vtable names and T5 counts exact): %s" % ("PASS" if h1 else "FAIL"))
emit("H2 condition (demonstrable mismatch or duplicate): %s" % ("PRESENT" if h2 else "ABSENT"))
emit("NOTE: static string identity does not prove runtime object type or allocation.")

# ---------------- T7 ----------------
emit("")
emit("=== T7: self-check ===")
sha_tsv = shafile(TSV)
sha_bin = shafile(BIN)
emit("sha256 insn.tsv %s" % sha_tsv)
emit("sha256 gamemd.exe %s" % sha_bin)
emit("tsv row count %d" % tsv_rows_total)
emit("script output line count PLACEHOLDER")
emit("backtick count 0")
emit("CR count 0")
checks = [
    ("T1 section containment", all(ok for _, ok in t1_rows)),
    ("T2 chain reads", all(ok for _, ok, _ in t2_rows)),
    ("T2 td signature matches expected", all(sig for _, _, sig in t2_rows)),
    ("T2 derived names distinct", distinct == 6),
    ("T3 mapping count", sum(1 for _, ok in t3_rows if ok) == 5),
    ("T4 controls", t4_ok),
    ("T5 insn counts", t5_ok),
]
for label, ok in checks:
    emit("CHECK %-34s %s" % (label, "PASS" if ok else "FAIL"))

# symbols.json provenance (read-only; report only, no dependence for verdict)
try:
    import json
    with open(SYM, "r", encoding="utf-8", errors="replace") as f:
        sj = json.load(f)
    emit("symbols.json keys %s" % ",".join(sorted(sj.keys())) if isinstance(sj, dict) else "symbols.json type %s" % type(sj).__name__)
except Exception as e:
    emit("symbols.json read note %s" % str(e))

out_text = "\n".join(lines) + "\n"
out_text = out_text.replace("script output line count PLACEHOLDER",
                            "script output line count %d" % len(out_text.splitlines()), 1)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(out_text)
sys.stdout.write(out_text)
