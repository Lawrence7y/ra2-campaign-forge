import hashlib, os, re, sys
import pefile

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
LINE = []
def emit(s=""):
    LINE.append(str(s))

def sha256_prefix(path, n=16):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()[:n]

CALLEES = [
    ("FreeForAll", 0x5C5CE0, 0x5D8270),
    ("MPCooperative", 0x5C1470, 0x5D82B0),
    ("MultiplayerBattle", 0x5C0DD0, 0x5D8170),
    ("MultiplayerManBattle", 0x5C6150, 0x5D81B0),
    ("MultiplayerSiege", 0x5CA630, 0x5D81F0),
    ("UnholyAlliance", 0x5CB3A0, 0x5D8230),
]
DERIVED = [0x7EEE80, 0x7EEE8C, 0x7EEE98, 0x7EEEA4, 0x7EEEB0, 0x7EEEBC]
VTVALS = [0x7EEE74] + DERIVED
VTHEX = {v: "0x%x" % v for v in VTVALS}

# one-pass index of exact instruction starts and body-relevant rows
starts = {}
by_addr = {}
rows = 0
with open(TSV, "r", encoding="utf-8", newline="") as f:
    for line in f:
        rows += 1
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            continue
        a = int(p[0], 16)
        by_addr[a] = (p[1], p[2], p[3])
        starts[a] = True
indices = sorted(starts)

def body(entry, cap=600):
    if entry not in by_addr:
        return [], "missing"
    out = []
    trunc = "no"
    for a in indices:
        if a < entry:
            continue
        if len(out) >= cap:
            trunc = "yes_cap600"
            break
        b, m, o = by_addr[a]
        out.append((a, b, m, o))
        if m == "ret":
            break
    else:
        if trunc == "no":
            trunc = "no_ret_to_eof"
    return out, trunc

def body_end(b):
    return b[-1][0] if b else None

def contains_imm(operand, val):
    # match case-insensitive hexadecimal immediates as standalone tokens
    pat = r"(?<![0-9A-Fa-f])0x%x(?![0-9A-Fa-f])" % val
    return bool(re.search(pat, operand))

def store_rows(b):
    out = []
    for a, raw, m, o in b:
        if m.startswith("mov") and "," in o:
            dst, src = o.split(",", 1)
            if "[" in dst:
                form = "immediate" if re.match(r"^\s*(0x[0-9A-Fa-f]+|\-?\d+)\s*$", src) else "register_or_other"
                out.append((a, m, o, dst.strip(), src.strip(), form))
        elif m in ("stosd", "stosq", "stosw", "stosb"):
            out.append((a, m, o, "<edi>", "eax_or_acc", "implicit_acc"))
    return out

pe = pefile.PE(BIN, fast_load=True)

def va_to_off(va):
    for s in pe.sections:
        start = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if start <= va < start + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (va - start)
    raise ValueError("unmapped VA 0x%X" % va)

_bin_file = open(BIN, "rb")
def pe_bytes(va, n):
    _bin_file.seek(va_to_off(va))
    return _bin_file.read(n)

emit("=== R293DD Card B evidence ===")
emit("TSV=%s" % TSV)
emit("BIN=%s" % BIN)
emit("image_base=0x%X" % pe.OPTIONAL_HEADER.ImageBase)
emit("")

emit("=== T1 entry bytes ===")
t1 = {}
for name, e, s1 in CALLEES:
    present = e in by_addr
    pb = pe_bytes(e, 16) if present else b""
    tsvb = bytes.fromhex(by_addr[e][0]) if present else b""
    verdict = "MATCH" if present and pb[:len(tsvb)] == tsvb else "MISMATCH"
    t1[name] = present and verdict == "MATCH"
    emit("%s entry=0x%X in_tsv=%s PE16=%s TSV4=%s verdict=%s" % (
        name, e, present, pb.hex(), by_addr[e][0] if present else "NA", verdict))
emit("")

emit("=== T2 bodies ===")
bodies = {}
for name, e, s1 in CALLEES:
    b, tr = body(e)
    bodies[name] = b
    emit("-- %s entry=0x%X end=0x%X count=%d trunc=%s" % (name, e, body_end(b) or 0, len(b), tr))
    for a, raw, m, o in b:
        emit("0x%X\t%s\t%s\t%s" % (a, raw, m, o))
emit("")

emit("=== T3 vtable immediates / calls / stores ===")
t3 = {}
for name, e, s1 in CALLEES:
    b = bodies[name]
    hits = []
    for a, raw, m, o in b:
        for v in VTVALS:
            if contains_imm(o, v):
                hits.append((a, m, o, VTHEX[v]))
    calls = []
    for a, raw, m, o in b:
        if m == "call":
            mt = re.search(r"0x([0-9A-Fa-f]+)", o)
            calls.append((a, o, "0x" + mt.group(1) if mt else "indirect"))
    stores = store_rows(b)
    derived_stores = [h for h in hits if h[3] in {VTHEX[v] for v in DERIVED}]
    t3[name] = hits
    emit("-- %s entry=0x%X vt_hits=%d derived_hits=%d calls=%d stores=%d" % (
        name, e, len(hits), len(derived_stores), len(calls), len(stores)))
    for h in hits:
        emit("VT_HIT 0x%X %s %s value=%s" % h)
    for c in calls:
        emit("CALL 0x%X %s target=%s" % c)
    for s in stores:
        emit("STORE 0x%X %s %s dst=%s src=%s form=%s" % s)
emit("")

emit("=== T4 slot1 call sites ===")
t4 = {}
for name, e, s1 in CALLEES:
    sb, strunc = body(s1, cap=600)
    found = []
    for a, raw, m, o in sb:
        if m == "call":
            mt = re.search(r"0x([0-9A-Fa-f]+)", o)
            if mt and int(mt.group(1), 16) == e:
                found.append(a)
    t4[name] = len(found) > 0
    emit("%s slot1=0x%X callee=0x%X call_sites=%s match=%s trunc=%s" % (
        name, s1, e, ",".join("0x%X" % a for a in found) or "NONE", len(found) > 0, strunc))
emit("")

emit("=== T5 verdict ===")
overall = []
for name, e, s1 in CALLEES:
    h = t3[name]
    derived_hits = [x for x in h if x[3] in {VTHEX[v] for v in DERIVED}]
    verdict = "H1" if derived_hits else "H2"
    overall.append(verdict)
    stores = store_rows(bodies[name])
    fields = sorted({s[3] for s in stores})
    emit("%s verdict=%s derived_vt_stores=%d distinct_store_dsts=%d fields=%s" % (
        name, verdict, len(derived_hits), len(fields), ",".join(fields) if fields else "NONE"))
ov = "H1" if any(x == "H1" for x in overall) else ("H2" if all(x == "H2" for x in overall) else "MIXED")
emit("overall=%s" % ov)
emit("derived_vptr_store_exists_in_any_body=%s" % ("YES" if ov == "H1" else "NO"))
emit("note=static_bytes_only_no_runtime_layout_inference")
emit("")

emit("=== T6 controls ===")
pos, ptr = body(0x5D7FD0, cap=600)
posh = []
for a, raw, m, o in pos:
    if contains_imm(o, 0x7EEE74):
        posh.append((a, m, o))
pos_pass = len(posh) > 0
emit("positive_control=0x5D7FD0 hits=%d trunc=%s result=%s" % (len(posh), ptr, "PASS" if pos_pass else "FAIL"))
for a, m, o in posh:
    emit("POS_HIT 0x%X %s %s" % (a, m, o))
neg, ntr = body(0x5D8900, cap=600)
negh = []
for a, raw, m, o in neg:
    for v in DERIVED:
        if contains_imm(o, v):
            negh.append((a, m, o, VTHEX[v]))
neg_pass = len(negh) == 0
emit("negative_control=0x5D8900 hits=%d trunc=%s result=%s" % (len(negh), ntr, "PASS" if neg_pass else "FAIL"))
for h in negh:
    emit("NEG_HIT 0x%X %s %s value=%s" % h)
emit("")

passed = {
    "T1": all(t1.values()),
    "T2": len(bodies) == 6 and all(len(b) > 0 for b in bodies.values()),
    "T3": len(t3) == 6,
    "T4": all(t4.values()),
    "T5": ov in ("H1", "H2", "MIXED"),
    "T6": pos_pass and neg_pass,
}
emit("=== self_check ===")
emit("sha256_insn_tsv_prefix=%s" % sha256_prefix(TSV))
emit("sha256_gamemd_exe_prefix=%s" % sha256_prefix(BIN))
emit("tsv_row_count=%d" % rows)
final = "\n".join(LINE) + "\n"
final += "script_output_line_count=%d\n" % (len(LINE) + 4)
final += "backtick_count=%d\n" % final.count(chr(96))
final += "CR_count=%d\n" % final.count(chr(13))
final += "pass_fail_table=" + ",".join("%s:%s" % (k, "PASS" if v else "FAIL") for k, v in passed.items()) + "\n"
sys.stdout.write(final)

