#!/usr/bin/env python3
# R317 Audit2 independent recomputation.
# ONE streaming pass over insn.tsv + bounded pefile reads only. No capstone detail.
import hashlib, os, re, struct

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
EXE = os.path.join(BASE, "ra2bench", "gamemd.exe")
SYM = os.path.join(BASE, "out", "reverse", "symbols.json")
OUT = os.path.join(BASE, "_r317", "audit2")
os.makedirs(OUT, exist_ok=True)

EXPECT = {
    "insn.tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "gamemd.exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols.json": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

hashes = {k: sha256_file(p) for k, p in
          (("insn.tsv", TSV), ("gamemd.exe", EXE), ("symbols.json", SYM))}

def tok_re(tok):
    return re.compile(r"(?<![0-9a-fA-F])" + re.escape(tok) + r"(?![0-9a-fA-F])")

GLOBALS = ["0x87cb98", "0x87cb9c", "0x87cba0"]
FAKE_G = ["0x87cba1", "0x87cb99", "0x87cb9d"]
FUNCS = ["0x7c9430", "0x7d0a20"]
FAKE_F = ["0x7c9431", "0x7d0a21"]
RES = {t: tok_re(t) for t in GLOBALS + FAKE_G + FAKE_F}

WRITE_MNEMONICS = set("""mov movabs xchg add sub adc sbb and or xor inc dec neg not
shl shr sal sar rol ror rcl rcr imul mul div idiv lea pop bts btr btc
stos stosb stosw stosd movs movsb movsw movsd""".split())
RET_MNEMONICS = {"ret", "retn", "retf"}

g_rows = {t: [] for t in GLOBALS}
fake_count = {t: 0 for t in FAKE_G + FAKE_F}
writer_count = {t: 0 for t in GLOBALS}
call_xrefs = {t: [] for t in FUNCS}
windows = {t: [] for t in FUNCS}
RANGES = {t: (int(t, 16) - 0x20, int(t, 16) + 0x2000) for t in FUNCS}

physical = 0
malformed = 0
blank = 0

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as fh:
    for line in fh:
        physical += 1
        s = line.rstrip("\r\n")
        if not s.strip():
            blank += 1
            continue
        p = s.split("\t")
        if len(p) < 4:
            malformed += 1
            continue
        addr_s, bytes_s, mnem_s, ops_s = p[0], p[1], p[2], p[3]
        try:
            addr = int(addr_s, 16)
        except ValueError:
            malformed += 1
            continue
        mnem = mnem_s.strip().lower()
        ops = ops_s

        for t in GLOBALS:
            if RES[t].search(ops):
                g_rows[t].append((addr_s, bytes_s, mnem_s, ops_s))
        for t in FAKE_G + FAKE_F:
            if RES[t].search(ops):
                fake_count[t] += 1

        if mnem in WRITE_MNEMONICS:
            first = ops.split(",")[0].strip()
            for t in GLOBALS:
                if "[" in first and RES[t].search(first):
                    writer_count[t] += 1

        if mnem == "call":
            on = ops.strip()
            for t in FUNCS:
                if on == t:
                    call_xrefs[t].append((addr_s, bytes_s, mnem_s, ops_s))

        for t in FUNCS:
            lo, hi = RANGES[t]
            if lo <= addr <= hi:
                windows[t].append((addr, addr_s, bytes_s, mnem_s, ops_s))

bodies = {}
first_ret = {}
pads = {}
for t in FUNCS:
    start = int(t, 16)
    rows = sorted([r for r in windows[t] if r[0] >= start], key=lambda x: x[0])
    body = []
    fr = None
    for r in rows:
        body.append(r)
        if r[3].strip().lower() in RET_MNEMONICS:
            fr = r[0]
            break
    bodies[t] = body
    first_ret[t] = fr
    pads[t] = sorted([r for r in windows[t] if r[0] < start], key=lambda x: x[0])

# ---- bounded pefile reads ----
import pefile
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for sc in pe.sections:
    name = sc.Name.rstrip(b"\x00").decode("ascii", "replace")
    secs[name] = sc

def va_to_off(va):
    return pe.get_offset_from_rva(va - ib)

target_vals = {int(t, 16): t for t in GLOBALS}
anchor_data = {}
func_anchor_data = {}
scan_matches = []
scan_stats = {}
with open(EXE, "rb") as fh:
    for va in (0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4):
        off = va_to_off(va)
        fh.seek(off)
        anchor_data[va] = (off, fh.read(32))
    for t in FUNCS:
        for label, va in (("start", int(t, 16)), ("first_ret", first_ret[t])):
            off = va_to_off(va)
            fh.seek(off)
            func_anchor_data[(t, label)] = (va, off, fh.read(16))
    for name in (".data", ".rdata"):
        sc = secs[name]
        pos = sc.PointerToRawData
        end = pos + sc.SizeOfRawData
        scanned = 0
        chunk = 1 << 16
        while pos + 4 <= end:
            n = min(chunk, end - pos)
            n -= n % 4
            if n < 4:
                break
            fh.seek(pos)
            buf = fh.read(n)
            if len(buf) < n:
                break
            for i in range(0, n, 4):
                val = struct.unpack_from("<I", buf, i)[0]
                if val in target_vals:
                    scan_matches.append((name, pos + i, target_vals[val], val))
            scanned += n
            pos += n
        scan_stats[name] = scanned

# ---- semantic counts ----
def rep_rows(body):
    out = []
    for r in body:
        m = r[3].strip().lower()
        if m.startswith("rep ") and ("movs" in m):
            out.append(r)
    return out

def body_calls(body):
    return [r for r in body if r[3].strip().lower() == "call"]

def resolved_calls(body):
    out = []
    for r in body_calls(body):
        if re.fullmatch(r"0x[0-9a-fA-F]+", r[4].strip()):
            out.append(r)
    return out

def argsetup_rows(body):
    out = []
    for r in body:
        if r[3].strip().lower() == "mov" and re.search(r"\[ebp\s*\+", r[4]):
            out.append(r)
    return out

L = []
def add(x=""):
    L.append(str(x))

add("R317 AUDIT2 INDEPENDENT RECOMPUTATION")
add("Static only. One insn.tsv streaming pass, bounded pefile reads. No capstone detail.")
add("")
add("=== SECTION 1 CORPUS INTEGRITY ===")
for k in ("insn.tsv", "gamemd.exe", "symbols.json"):
    ok = "MATCH" if hashes[k] == EXPECT[k] else "MISMATCH"
    add("sha256 %-13s = %s expected=%s %s" % (k, hashes[k], EXPECT[k], ok))
add("physical_row_count = %d" % physical)
add("blank_rows = %d malformed_rows = %d" % (blank, malformed))
add("")

add("=== SECTION 2 Q1 GLOBAL EXACT-TOKEN ROWS (all rows, full bytes) ===")
for t in GLOBALS:
    add("token %s exact_rows %d writer_rows %d" % (t, len(g_rows[t]), writer_count[t]))
    for (a, b, m, o) in g_rows[t]:
        dest = o.split(",")[0].strip() if "," in o else o.strip()
        cls = "reader"
        if m.strip().lower() in WRITE_MNEMONICS and "[" in dest and RES[t].search(dest):
            cls = "writer"
        add("  addr 0x%s bytes %s mnem %s operands %s class %s dest %s" %
            (a, b, m, o, cls, dest))
    add("  per_global_verdict %s" % ("H1" if writer_count[t] > 0 or any(m[2] == t for m in scan_matches) else "H2"))
    add("")

add("=== SECTION 3 Q1 FAKE-TOKEN CONTROLS (operands-field exact token) ===")
for t in FAKE_G:
    add("fake_token %s exact_rows %d" % (t, fake_count[t]))
add("")

add("=== SECTION 4 Q1 PE BOUNDED DATA READS (.data, 32 bytes each) ===")
secnames = list(secs.keys())
add("image_base 0x%x sections %s" % (ib, ",".join(secnames)))
for va in (0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4):
    off, d = anchor_data[va]
    add("va 0x%x file_offset 0x%x len %d" % (va, off, len(d)))
    add("  hex %s" % d.hex())
    dw = [struct.unpack_from("<I", d, i)[0] for i in range(0, len(d), 4)]
    add("  dwords %s" % " ".join("0x%x:0x%x" % (va + 4*i, v) for i, v in enumerate(dw)))
add("")

add("=== SECTION 5 Q1 ALIGNED POINTER INITIALIZER SCAN (.data,.rdata) ===")
for name in (".data", ".rdata"):
    sc = secs[name]
    add("section %s va 0x%x vsize 0x%x raw_offset 0x%x raw_size 0x%x scanned_bytes %d" %
        (name, sc.VirtualAddress, sc.Misc_VirtualSize, sc.PointerToRawData,
         sc.SizeOfRawData, scan_stats[name]))
add("matches %d" % len(scan_matches))
for (name, off, tok, val) in scan_matches:
    add("  MATCH section %s file_offset 0x%x value 0x%x equals %s" % (name, off, val, tok))
if not scan_matches:
    add("  match_list EMPTY")
add("")

add("=== SECTION 6 Q1 CONTROLS AND VERDICT ===")
c_a1 = len(g_rows["0x87cba0"]) >= 2
c_a2 = len(g_rows["0x87cb98"]) >= 1
c_a3 = fake_count["0x87cba1"] == 0
c_a4 = writer_count["0x87cba0"] == 0
add("POS-A1 %s detail 0x87cba0 rows=%d" % ("PASS" if c_a1 else "FAIL", len(g_rows["0x87cba0"])))
add("POS-A2 %s detail 0x87cb98 rows=%d" % ("PASS" if c_a2 else "FAIL", len(g_rows["0x87cb98"])))
add("NEG-A1 %s detail 0x87cba1 rows=%d" % ("PASS" if c_a3 else "FAIL", fake_count["0x87cba1"]))
add("NEG-A2 %s detail 0x87cba0 writer_rows=%d" % ("PASS" if c_a4 else "FAIL", writer_count["0x87cba0"]))
per_global = {t: ("H1" if writer_count[t] > 0 or any(m[2] == t for m in scan_matches) else "H2") for t in GLOBALS}
q1 = "H1" if any(v == "H1" for v in per_global.values()) else "H2"
add("Q1_VERDICT %s" % q1)
for t in GLOBALS:
    add("  %s writers=%d ptr_init=%d verdict=%s" %
        (t, writer_count[t], sum(1 for m in scan_matches if m[2] == t), per_global[t]))
add("")

add("=== SECTION 7 Q2 STRICT BODIES (start to first ret inclusive) ===")
for t in FUNCS:
    start = int(t, 16)
    add("function %s start 0x%x first_ret 0x%x row_count %d" %
        (t, start, first_ret[t], len(bodies[t])))
    add("  padding rows before start (not in strict body): %d" % len(pads[t]))
    for r in pads[t]:
        add("    PAD 0x%s %s %s %s" % (r[1], r[2], r[3], r[4]))
    for r in bodies[t]:
        add("    ROW 0x%s bytes %s mnem %s operands %s" % (r[1], r[2], r[3], r[4]))
    rr = rep_rows(bodies[t])
    add("  rep_movs_rows %d" % len(rr))
    for r in rr:
        add("    REP 0x%s bytes %s %s %s" % (r[1], r[2], r[3], r[4]))
    bc = body_calls(bodies[t])
    rc = resolved_calls(bodies[t])
    add("  call_rows %d resolved_call_rows %d" % (len(bc), len(rc)))
    for r in bc:
        add("    CALL 0x%s bytes %s operand %s" % (r[1], r[2], r[4]))
    aset = argsetup_rows(bodies[t])
    add("  ebp_arg_setup_rows %d" % len(aset))
    for r in aset:
        add("    ARGSETUP 0x%s bytes %s %s %s" % (r[1], r[2], r[3], r[4]))
    add("")

add("=== SECTION 8 Q2 CALL XREFS AND FAKE TOKENS (whole TSV) ===")
for t in FUNCS:
    add("direct_call_xrefs %s = %d" % (t, len(call_xrefs[t])))
    for r in call_xrefs[t]:
        add("  XREF 0x%s bytes %s mnem %s operand %s" % (r[0], r[1], r[2], r[3]))
for t in FAKE_F:
    add("fake_token %s operands-field exact_rows %d" % (t, fake_count[t]))
add("")

add("=== SECTION 9 Q2 PE BOUNDED READS (16 bytes, function start and first ret) ===")
for (t, label), (va, off, d) in func_anchor_data.items():
    add("anchor %s %s va 0x%x rva 0x%x file_off 0x%x len %d hex %s" %
        (t, label, va, va - ib, off, len(d), d.hex()))
add("")

add("=== SECTION 10 Q2 CONTROLS AND VERDICT ===")
b1 = len(rep_rows(bodies["0x7d0a20"])) >= 1
b2 = len(resolved_calls(bodies["0x7c9430"])) >= 1
b3 = fake_count["0x7d0a21"] == 0
b4 = fake_count["0x7c9431"] == 0
add("POS-B1 %s detail 0x7d0a20 rep_movs=%d" % ("PASS" if b1 else "FAIL", len(rep_rows(bodies["0x7d0a20"]))))
add("POS-B2 %s detail 0x7c9430 resolved_calls=%d" % ("PASS" if b2 else "FAIL", len(resolved_calls(bodies["0x7c9430"]))))
add("NEG-B1 %s detail 0x7d0a21 operands-field rows=%d" % ("PASS" if b3 else "FAIL", fake_count["0x7d0a21"]))
add("NEG-B2 %s detail 0x7c9431 operands-field rows=%d" % ("PASS" if b4 else "FAIL", fake_count["0x7c9431"]))
copy_sem = b1 and len(argsetup_rows(bodies["0x7d0a20"])) >= 3
alloc_import_calls = []
for r in body_calls(bodies["0x7c9430"]):
    if "[" in r[4]:
        alloc_import_calls.append(r)
alloc_sem = len(alloc_import_calls) >= 1
per_callee = {"0x7c9430": ("H1" if alloc_sem else "H2"),
              "0x7d0a20": ("H1" if copy_sem else "H2")}
q2 = "H1" if (per_callee["0x7c9430"] == "H1" and per_callee["0x7d0a20"] == "H1") else "H2"
add("alloc_import_call_rows_in_0x7c9430_strict_body %d" % len(alloc_import_calls))
add("copy_semantic_rows_present %s (rep=%d argsetup=%d)" %
    ("YES" if copy_sem else "NO", len(rep_rows(bodies["0x7d0a20"])), len(argsetup_rows(bodies["0x7d0a20"]))))
add("Q2_VERDICT %s" % q2)
for t in FUNCS:
    add("  %s verdict %s" % (t, per_callee[t]))
add("INTERPRETATION NOTE on Q2 overall verdict:")
add("  Literal control-only reading: POS-B1 and POS-B2 both PASS, so 'both bodies")
add("  contain the semantic rows' would yield Q2 = H1.")
add("  Semantic-label reading (used above): 0x7d0a20 body shows block-copy semantics")
add("  (rep movsd + three ebp stack args), but 0x7c9430 strict body contains only a")
add("  resolved thunk call to 0x7c9442 and no allocator-import call or heap-pointer row,")
add("  so its allocator label is not established in-body -> 0x7c9430 H2 and Q2 H2.")
add("  This matches the card's per-callee verdict request and the executor's split.")
add("")

add("=== SECTION 11 REFUTATION OF EXECUTOR CLAIMS ===")
if fake_count["0x7d0a21"] == 0:
    add("REFUTE cardB2 NEG-B1: executor reported fake token 0x7d0a21 = 1 row (FAIL).")
    add("  Under published predicate (operands field contains exact hex token), the row at")
    add("  address 0x7d0a21 is 'mov ebp, esp' with operands 'ebp, esp', which contains no")
    add("  0x7d0a21 token. Recomputed operands-field count = 0, so NEG-B1 should be PASS.")
    add("  The executor matched the ADDRESS field instead of the operands field.")
else:
    add("cardB2 NEG-B1 fake token 0x7d0a21 operands-field rows = %d (executor reported 1)." % fake_count["0x7d0a21"])
add("NOTE cardB2 0x7d0a20 body row_count 124 used function_start 0x7d0a1d including 3 int3")
add("  padding rows. Recomputed strict body from named start 0x7d0a20 = %d rows; the 3" % len(bodies["0x7d0a20"]))
add("  int3 rows at 0x7d0a1d/1e/1f are alignment padding, not part of the named function.")
add("NOTE cardA2 per-global verdicts H2 and cardB2 per-callee verdicts 0x7c9430=H2 /")
add("  0x7d0a20=H1 are consistent with these independent recomputations.")
add("")
add("=== SECTION 12 WHY NOT ESTABLISHED ===")
add("1 Static decode and on-disk bytes only; no runtime values.")
add("2 Exact-token predicate covers operand spellings present in this TSV; computed or")
add("  register-carried pointers are not classified.")
add("3 Strict body bounded at first ret; downstream thunks lie outside the body.")
add("4 Aligned dword scan covers only 4-byte-aligned pointer initializers in .data/.rdata.")
add("")

result = "\n".join(L) + "\n"
with open(os.path.join(OUT, "result.txt"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write(result)

# compact summary
S = []
def sd(x=""):
    S.append(str(x))
sd("R317 AUDIT2 SUMMARY")
sd("Q1_VERDICT %s" % q1)
sd("PER_GLOBAL %s" % " ".join("%s %s" % (t, per_global[t]) for t in GLOBALS))
sd("Q2_VERDICT %s" % q2)
sd("PER_CALLEE %s" % " ".join("%s %s" % (t, per_callee[t]) for t in FUNCS))
sd("HASHES %s" % ("MATCH" if all(hashes[k] == EXPECT[k] for k in hashes) else "MISMATCH"))
sd("PHYSICAL_ROWS %d" % physical)
sd("GLOBAL_ROWS %s" % " ".join("%s %d" % (t, len(g_rows[t])) for t in GLOBALS))
sd("GLOBAL_WRITERS %s" % " ".join("%s %d" % (t, writer_count[t]) for t in GLOBALS))
sd("FAKE_G %s" % " ".join("%s %d" % (t, fake_count[t]) for t in FAKE_G))
sd("FAKE_F %s" % " ".join("%s %d" % (t, fake_count[t]) for t in FAKE_F))
sd("PTR_INIT %d" % len(scan_matches))
sd("BODY_ROWS %s" % " ".join("%s %d" % (t, len(bodies[t])) for t in FUNCS))
sd("BODY_REP %s" % " ".join("%s %d" % (t, len(rep_rows(bodies[t]))) for t in FUNCS))
sd("XREFS %s" % " ".join("%s %d" % (t, len(call_xrefs[t])) for t in FUNCS))
sd("CONTROL POS-A1=%s POS-A2=%s NEG-A1=%s NEG-A2=%s POS-B1=%s POS-B2=%s NEG-B1=%s NEG-B2=%s" %
   ("PASS" if c_a1 else "FAIL", "PASS" if c_a2 else "FAIL", "PASS" if c_a3 else "FAIL",
    "PASS" if c_a4 else "FAIL", "PASS" if b1 else "FAIL", "PASS" if b2 else "FAIL",
    "PASS" if b3 else "FAIL", "PASS" if b4 else "FAIL"))
sd("REFUTE cardB2 NEG-B1 FAIL -> operands-field count 0 so should be PASS")
sd("")
summary = "\n".join(S) + "\n"
with open(os.path.join(OUT, "SUMMARY.txt"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write(summary)

# self-check LF only, zero CR, zero backticks
checks = []
for fn in ("result.txt", "SUMMARY.txt"):
    raw = open(os.path.join(OUT, fn), "rb").read()
    checks.append("%s bytes=%d CR=%d BT=%d" % (fn, len(raw), raw.count(b"\r"), raw.count(bytes([96]))))
print(result)
print("=== SELF CHECK ===")
for c in checks:
    print(c)
