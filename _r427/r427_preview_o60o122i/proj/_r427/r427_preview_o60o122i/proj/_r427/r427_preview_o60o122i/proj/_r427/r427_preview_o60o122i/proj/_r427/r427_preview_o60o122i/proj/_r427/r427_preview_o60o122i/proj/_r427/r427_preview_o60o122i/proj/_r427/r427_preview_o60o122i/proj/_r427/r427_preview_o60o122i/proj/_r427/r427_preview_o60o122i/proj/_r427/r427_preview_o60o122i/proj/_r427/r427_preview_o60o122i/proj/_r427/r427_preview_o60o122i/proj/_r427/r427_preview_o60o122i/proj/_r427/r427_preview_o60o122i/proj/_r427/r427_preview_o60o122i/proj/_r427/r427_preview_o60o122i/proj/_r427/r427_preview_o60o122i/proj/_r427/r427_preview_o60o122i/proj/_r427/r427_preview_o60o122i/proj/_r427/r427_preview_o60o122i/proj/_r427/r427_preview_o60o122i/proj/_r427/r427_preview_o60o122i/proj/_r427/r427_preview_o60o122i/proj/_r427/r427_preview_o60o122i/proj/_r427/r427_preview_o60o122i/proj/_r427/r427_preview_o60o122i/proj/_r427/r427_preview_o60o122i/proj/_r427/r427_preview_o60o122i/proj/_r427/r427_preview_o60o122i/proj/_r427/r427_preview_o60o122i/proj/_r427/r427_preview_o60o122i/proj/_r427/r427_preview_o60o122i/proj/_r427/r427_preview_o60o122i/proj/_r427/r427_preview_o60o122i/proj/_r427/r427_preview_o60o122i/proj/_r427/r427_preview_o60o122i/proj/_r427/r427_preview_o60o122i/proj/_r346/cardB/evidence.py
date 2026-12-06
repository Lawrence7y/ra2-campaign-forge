import hashlib
import struct
import os
import re

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r346/cardB/result.txt"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

RANGES = [
    ("B1", 0x7CF79C, 0x7CF7BC),
    ("B2", 0x7CF7E8, 0x7CFB12),
    ("B3", 0x7CFB13, 0x7CFE1B),
]
TRACKED = [0xB78B88, 0xB78B90, 0xB78B98]
FAKE_RVAS = [0x3E127D, 0x3E1291]

WRITE_MNEMONICS = set(
    "mov movzx movsx movsxd and or xor add sub adc sbb inc dec neg not "
    "shl shr sar rol ror sal imul mul xchg pop bts btr btc".split()
)

out = []
def emit(s=""):
    out.append(str(s))

# ---------- PE pass (single read) ----------
with open(PE, "rb") as fh:
    pe_data = fh.read()
pe_hash = hashlib.sha256(pe_data).hexdigest()

e_lfanew = struct.unpack_from("<I", pe_data, 0x3C)[0]
assert pe_data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00", "bad PE signature"
coff = e_lfanew + 4
machine, nsec, ts, psym, nsym, sizeopt, chars = struct.unpack_from("<HHIIIHH", pe_data, coff)
opt = coff + 20
magic = struct.unpack_from("<H", pe_data, opt)[0]
assert magic == 0x10B, "not PE32"
image_base = struct.unpack_from("<I", pe_data, opt + 28)[0]
dd_off = opt + 96
imp_rva, imp_size = struct.unpack_from("<II", pe_data, dd_off + 8)

secs = []
so = opt + sizeopt
for i in range(nsec):
    b = pe_data[so + i * 40: so + (i + 1) * 40]
    name = b[:8].rstrip(b"\x00").decode("latin1")
    vsize, va, sraw, praw = struct.unpack_from("<IIII", b, 8)
    secs.append({"name": name, "vsize": vsize, "va": va, "sraw": sraw, "praw": praw})

def rva_to_off(rva, size=1):
    for s in secs:
        span = max(s["vsize"], s["sraw"])
        if s["va"] <= rva < s["va"] + span:
            off = s["praw"] + rva - s["va"]
            if off + size <= len(pe_data):
                return off
    if rva < len(pe_data) and rva + size <= len(pe_data):
        return rva
    return None

def cstr(rva):
    off = rva_to_off(rva)
    if off is None:
        return "<unmapped>"
    end = pe_data.find(b"\x00", off)
    if end < 0:
        end = off
    return pe_data[off:end].decode("latin1")

def dword_at_rva(rva):
    off = rva_to_off(rva, 4)
    if off is None:
        return None
    return struct.unpack_from("<I", pe_data, off)[0]

iat_map = {}
descs = []
off = rva_to_off(imp_rva)
idx = 0
while off is not None:
    d = pe_data[off + idx * 20: off + (idx + 1) * 20]
    if len(d) < 20:
        break
    oft, tds, fwc, name_rva, ft = struct.unpack_from("<IIIII", d, 0)
    if oft == 0 and name_rva == 0 and ft == 0:
        break
    dll = cstr(name_rva)
    thunk_base = oft if oft else ft
    j = 0
    while True:
        tv = dword_at_rva(thunk_base + j * 4)
        if tv is None or tv == 0:
            break
        iat_rva = ft + j * 4
        if tv & 0x80000000:
            api = "ordinal_%d" % (tv & 0xFFFF)
            hint = None
            hn_rva = None
        else:
            hn_rva = tv
            hoff = rva_to_off(hn_rva, 2)
            hint = struct.unpack_from("<H", pe_data, hoff)[0] if hoff is not None else None
            api = cstr(hn_rva + 2)
        raw_iat = dword_at_rva(iat_rva)
        iat_map[iat_rva] = {
            "dll": dll,
            "api": api,
            "hint": hint,
            "thunk_rva": thunk_base + j * 4,
            "hn_rva": hn_rva,
            "raw_iat": raw_iat,
            "lookup": tv,
        }
        j += 1
    descs.append((dll, name_rva, thunk_base, ft, j))
    idx += 1

# ---------- TSV pass (single streaming read) ----------
h = hashlib.sha256()
rows = {rid: [] for rid, _, _ in RANGES}
total = 0
pfail = 0
with open(TSV, "rb") as fh:
    for raw in fh:
        h.update(raw)
        total += 1
        try:
            line = raw.decode("utf-8").rstrip("\r\n")
            parts = line.split("\t")
            if len(parts) != 4:
                raise ValueError("column count")
            addr = int(parts[0], 16)
            bts = parts[1]
            mnem = parts[2]
            ops = parts[3]
            bytes.fromhex(bts)
        except Exception:
            pfail += 1
            continue
        for rid, lo, hi in RANGES:
            if lo <= addr <= hi:
                rows[rid].append((addr, bts, mnem, ops))
tsv_hash = h.hexdigest()

# ---------- Emit ----------
emit("CARD_B_EVIDENCE_BEGIN")
emit("HASH_TSV_ACTUAL " + tsv_hash)
emit("HASH_TSV_EXPECT " + EXP_TSV)
emit("HASH_TSV_MATCH " + ("PASS" if tsv_hash == EXP_TSV else "FAIL"))
emit("HASH_PE_ACTUAL " + pe_hash)
emit("HASH_PE_EXPECT " + EXP_PE)
emit("HASH_PE_MATCH " + ("PASS" if pe_hash == EXP_PE else "FAIL"))
emit("TSV_PHYSICAL_LINES " + str(total))
emit("TSV_EXPECTED_LINES 1392706")
emit("TSV_LINE_MATCH " + ("PASS" if total == 1392706 else "FAIL"))
emit("TSV_PARSE_FAILURES " + str(pfail))
emit("PE_MACHINE 0x%04x" % machine)
emit("PE_SECTION_COUNT %d" % nsec)
emit("PE_IMAGE_BASE 0x%08x" % image_base)
emit("PE_IMPORT_DIR_RVA 0x%08x SIZE 0x%08x" % (imp_rva, imp_size))
emit("PE_SECTION_TABLE_BEGIN")
for s in secs:
    emit("SEC %-8s VA 0x%08x VSIZE 0x%08x RAW 0x%08x PRVA 0x%08x" %
         (s["name"], s["va"], s["vsize"], s["sraw"], s["praw"]))
emit("PE_SECTION_TABLE_END")
emit("IMPORT_DESCRIPTORS %d" % len(descs))
emit("IAT_SLOTS %d" % len(iat_map))
for dll, nr, tb, ft, cnt in descs:
    emit("IMPORT_DESC DLL %s NAME_RVA 0x%08x THUNK_BASE 0x%08x FIRST_THUNK 0x%08x SLOTS %d" %
         (dll, nr, tb, ft, cnt))

def pe_bytes_at(va, n):
    rva = va - image_base
    off = rva_to_off(rva, n)
    if off is None:
        return None
    return pe_data[off:off + n]

ctrl_start = True
ctrl_end = True
ctrl_iat_unique = True
ctrl_bytes = True
ctrl_fake = True

for rid, lo, hi in RANGES:
    rr = sorted(rows[rid], key=lambda x: x[0])
    emit("")
    emit("=== BODY %s INSTRUCTION ROWS 0x%08x..0x%08x ===" % (rid, lo, hi))
    emit("BODY_ROW_COUNT %d" % len(rr))
    for a, b, m, o in rr:
        emit("0x%08x\t%s\t%s\t%s" % (a, b, m, o))
    starts = [x for x in rr if x[0] == lo]
    ends = [x for x in rr if x[0] == hi]
    emit("START_ROW_COUNT %d" % len(starts))
    emit("END_ROW_COUNT %d" % len(ends))
    if len(starts) != 1:
        ctrl_start = False
    if len(ends) != 1:
        ctrl_end = False

    emit("--- BODY %s IAT CALLS ---" % rid)
    calls = []
    ff_bytes = 0
    for a, b, m, o in rr:
        bl = b.lower()
        for tok in ("ff15", "ff16"):
            st = 0
            while True:
                i = bl.find(tok, st)
                if i < 0:
                    break
                if i % 2 == 0:
                    ff_bytes += 1
                    emit("FFBYTE_SCAN 0x%08x %s opcode=%s row_mnem=%s row_ops=%s" % (a, b, tok, m, o))
                st = i + 2
        if not m.lower().startswith("call"):
            continue
        bl = b.lower()
        hits = []
        for tok in ("ff15", "ff16"):
            st = 0
            while True:
                i = bl.find(tok, st)
                if i < 0:
                    break
                if i % 2 == 0 and i + 12 <= len(bl):
                    hits.append((i, tok))
                st = i + 2
        for i, tok in hits:
            disp = struct.unpack("<I", bytes.fromhex(bl[i + 4:i + 12]))[0]
            va = disp
            rva = va - image_base
            info = iat_map.get(rva)
            calls.append((a, b, m, o, tok, va, rva, info))
    emit("FFBYTE_SCAN_COUNT %d" % ff_bytes)
    emit("IAT_CALL_COUNT %d" % len(calls))
    if not calls:
        emit("NO_IAT_CALLS")
    for a, b, m, o, tok, va, rva, info in calls:
        if info is None:
            ctrl_iat_unique = False
            emit("IATCALL 0x%08x %s opcode=%s mnem=%s ops=%s TARGET_VA 0x%08x RVA 0x%08x RESOLVE UNRESOLVED" %
                 (a, b, tok, m, o, va, rva))
        else:
            emit("IATCALL 0x%08x %s opcode=%s mnem=%s ops=%s TARGET_VA 0x%08x RVA 0x%08x DLL %s API %s HINT %s THUNK_RVA 0x%08x HINTNAME_RVA %s RAW_IAT_DWORD %s" %
                 (a, b, tok, m, o, va, rva,
                  info["dll"], info["api"],
                  ("None" if info["hint"] is None else str(info["hint"])),
                  info["thunk_rva"],
                  ("None" if info["hn_rva"] is None else "0x%08x" % info["hn_rva"]),
                  ("None" if info["raw_iat"] is None else "0x%08x" % info["raw_iat"])))
        pb = pe_bytes_at(a, len(bytes.fromhex(b)))
        tb = bytes.fromhex(b)
        ok = (pb is not None and pb == tb)
        if not ok:
            ctrl_bytes = False
        emit("BYTECHECK IAT_CALL 0x%08x %s" % (a, "PASS" if ok else "FAIL"))

    emit("--- BODY %s TRACKED GLOBAL REFERENCES ---" % rid)
    refs = []
    for a, b, m, o in rr:
        ol = o.lower()
        for t in TRACKED:
            pat = re.compile(r'(?<![0-9a-f])0x%x(?![0-9a-f])' % t)
            if not pat.search(ol):
                continue
            first = ol.split(",")[0]
            is_dest = bool(pat.search(first))
            w = is_dest and m.lower() in WRITE_MNEMONICS
            refs.append((a, b, m, o, t, "write" if w else "read"))
    emit("TRACKED_REF_COUNT %d" % len(refs))
    for a, b, m, o, t, direction in refs:
        emit("GREF 0x%08x %s %s GLOBAL 0x%08x DIR %s OPS %s" % (a, b, m, t, direction, o))
        if direction == "write":
            pb = pe_bytes_at(a, len(bytes.fromhex(b)))
            tb = bytes.fromhex(b)
            ok = (pb is not None and pb == tb)
            if not ok:
                ctrl_bytes = False
            emit("BYTECHECK WRITE 0x%08x %s" % (a, "PASS" if ok else "FAIL"))
    writes = [x for x in refs if x[5] == "write"]
    emit("WRITE_COUNT %d" % len(writes))
    for a, b, m, o, t, direction in writes:
        emit("WRITE 0x%08x %s %s GLOBAL 0x%08x OPS %s" % (a, b, m, t, o))

emit("")
emit("=== WRITE SIGNATURE COMPARISON ===")
sigs = {}
for rid, lo, hi in RANGES:
    s = []
    for a, b, m, o in sorted(rows[rid], key=lambda x: x[0]):
        ol = o.lower()
        for t in TRACKED:
            pat = re.compile(r'(?<![0-9a-f])0x%x(?![0-9a-f])' % t)
            if pat.search(ol):
                first = ol.split(",")[0]
                if pat.search(first) and m.lower() in WRITE_MNEMONICS:
                    s.append((a, t, m, b))
    sigs[rid] = s
    emit("%s_SIGNATURE %s" % (rid, ";".join("0x%08x:g0x%08x:%s:%s" % x for x in s) if s else "NONE"))

emit("")
emit("=== CONTROLS ===")
emit("CTRL_HASH_TSV " + ("PASS" if tsv_hash == EXP_TSV else "FAIL"))
emit("CTRL_HASH_PE " + ("PASS" if pe_hash == EXP_PE else "FAIL"))
emit("CTRL_TSV_ROWS " + ("PASS" if total == 1392706 else "FAIL"))
emit("CTRL_TSV_PARSE_FAILURES " + ("PASS" if pfail == 0 else "FAIL"))
emit("CTRL_START_END_UNIQUE " + ("PASS" if ctrl_start and ctrl_end else "FAIL"))
emit("CTRL_IAT_TARGETS_UNIQUE " + ("PASS" if ctrl_iat_unique else "FAIL"))
for fake in FAKE_RVAS:
    n = sum(1 for k in iat_map if k == fake)
    if n != 0:
        ctrl_fake = False
    emit("CTRL_FAKE_RVA 0x%08x MATCHES %d %s" % (fake, n, "PASS" if n == 0 else "FAIL"))
emit("CTRL_PE_BYTES_MATCH_TSV " + ("PASS" if ctrl_bytes else "FAIL"))
allpass = (tsv_hash == EXP_TSV and pe_hash == EXP_PE and total == 1392706 and
           pfail == 0 and ctrl_start and ctrl_end and ctrl_iat_unique and
           ctrl_bytes and ctrl_fake)
emit("CTRL_ALL " + ("PASS" if allpass else "FAIL"))
emit("CARD_B_EVIDENCE_END")

with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(out) + "\n")
print("wrote", OUT, "lines", len(out))
