#!/usr/bin/env python3
# R297-A evidence: static analysis of 0x7c8d20 in ra2bench/gamemd.exe
# One shot: emits all discriminator evidence; never launches gamemd.exe.
import os, re, json, struct, hashlib
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN  = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV  = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM  = os.path.join(ROOT, "out/reverse/symbols.json")

TARGET = 0x7c8d20
FAKE   = 0x7c8d21
CALLER = 0x7c8e25
SITES  = (0x7c8e62, 0x7c8ea1)
KNOWN_PUSH = (0x4013b1, 0x4015c3, 0x7348d2, 0x734e89)
KNOWN_CALL = (0x4015d2, 0x734e93)

def hx(x):
    return "0x%x" % x if x is not None else "NA"

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

print("=== INPUT HASHES ===")
print("binary  sha256", sha(BIN), BIN)
print("tsv     sha256", sha(TSV), TSV)
print("symbols sha256", sha(SYM), SYM)

# ---------------- PE setup (pefile VA -> file offset) ----------------
pe = pefile.PE(BIN, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
with open(BIN, "rb") as f:
    FB = f.read()

def va_to_off(va):
    rva = va - IB
    for s in pe.sections:
        sv = s.VirtualAddress
        extent = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if sv <= rva < sv + extent:
            off = s.PointerToRawData + (rva - sv)
            if off < 0 or off >= len(FB):
                return None, s.Name.decode(errors="replace").rstrip("\x00"), rva
            return off, s.Name.decode(errors="replace").rstrip("\x00"), rva
    return None, None, rva

def off_to_va(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return IB + s.VirtualAddress + (off - s.PointerToRawData), s.Name.decode(errors="replace").rstrip("\x00")
    return None, None

def read_va(va, n):
    off, sec, rva = va_to_off(va)
    if off is None or off + n > len(FB):
        return None, off, sec
    return FB[off:off + n], off, sec

print("\n=== PE INFO ===")
print("ImageBase", hx(IB), "sections", pe.FILE_HEADER.NumberOfSections)
raw3, off3, sec3 = read_va(TARGET, 3)
print("raw bytes at target via VA mapping:", raw3.hex() if raw3 else "NA",
      "fileoff", hx(off3), "section", sec3)

# ---------------- TSV single pass ----------------
# addr(int) -> (bytes_hex, mnemonic, operands)
insn = {}
order = []
call_target = {}   # addr -> row   (decoded target == TARGET)
jmp_target = {}
literal_rows = {}  # addr -> row   (TARGET literal string in operands)
push_hits = {}     # addr -> row   (push of TARGET)
fake_call = {}     # addr -> row   (call/jmp target == FAKE)
fake_literal = {}
line_count = 0
lit_re = re.compile(r"(?<![0-9a-fA-F])7c8d20(?![0-9a-fA-F])", re.I)
lit_fake_re = re.compile(r"(?<![0-9a-fA-F])7c8d21(?![0-9a-fA-F])", re.I)
imm_re = re.compile(r"0x([0-9a-fA-F]+)")

def imm_addrs(op):
    return [int(x, 16) for x in imm_re.findall(op)]

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        b, m, op = p[1], p[2], p[3]
        insn[a] = (b, m, op)
        order.append(a)
        line_count += 1
        if lit_re.search(op):
            literal_rows[a] = (b, m, op)
        if lit_fake_re.search(op):
            fake_literal[a] = (b, m, op)
        vals = imm_addrs(op)
        if m == "push" and TARGET in vals:
            push_hits[a] = (b, m, op)
        if m in ("call", "jmp") and TARGET in vals:
            (call_target if m == "call" else jmp_target)[a] = (b, m, op, "operand")
        if m in ("call", "jmp") and FAKE in vals:
            fake_call[a] = (b, m, op, "operand")
        if m in ("call", "jmp") and len(b) >= 10 and b[:2] in ("e8", "e9"):
            disp = struct.unpack("<i", bytes.fromhex(b[2:10]))[0]
            dec = (a + len(b) // 2 + disp) & 0xffffffff
            if dec == TARGET:
                (call_target if m == "call" else jmp_target)[a] = (b, m, op, "rel32")
            if dec == FAKE:
                fake_call[a] = (b, m, op, "rel32")

print("\n=== TSV LOAD ===")
print("instruction rows", line_count, "distinct addresses", len(insn))

cited = set()

def emit(a, b, m, op, extra=""):
    cited.add(a)
    print("%10s  %-24s %-8s %-42s %s" % (hx(a), b, m, op, extra))

# ---------------- (1) ret-bounded body ----------------
print("\n=== (1) RET-BOUNDED BODY FROM 0x7c8d20 ===")
body = []
cur = TARGET
ret_count = 0
mismatch = 0
for _ in range(200):
    row = insn.get(cur)
    if row is None:
        print("STOP: no TSV row at", hx(cur))
        break
    b, m, op = row
    rb, off, sec = read_va(cur, len(b) // 2)
    ok = rb is not None and rb.hex() == b.lower()
    if not ok:
        mismatch += 1
    emit(cur, b, m, op, "pe_ok=%s off=%s sec=%s" % (ok, hx(off), sec))
    body.append((cur, b, m, op, ok))
    if m.startswith("ret"):
        ret_count += 1
        if ret_count >= 3:
            break
    step = len(b) // 2
    if step == 0:
        break
    cur = (cur + step) & 0xffffffff

body_bytes = "".join(x[1] for x in body)
print("BODY instruction count:", len(body))
print("BODY ret boundaries:", ret_count)
# Segmentation: the literal card limit is 3 ret boundaries, but only the first
# ret-bounded chunk is the function entered at TARGET; later chunks are
# adjacent, independently entered functions (their own push ebp / mov ebp,esp).
first_end = None
for i, (a, b, m, op, ok) in enumerate(body):
    if m.startswith("ret"):
        first_end = i
        break
if first_end is not None:
    fn1 = body[:first_end + 1]
    print("FUNC1 entry-to-first-ret instruction count:", len(fn1))
    print("FUNC1 first-ret address:", hx(fn1[-1][0]))
    print("FUNC1 bytes:", "".join(x[1] for x in fn1))
    print("FUNC1 byte length:", sum(len(x[1]) // 2 for x in fn1))
    fn1_slots = {}
    _sr = re.compile(r"\[(ebp|esp)(?:\s*([\+\-])\s*(0x[0-9a-fA-F]+|\d+))?\]")
    for a, b, m, op, ok in fn1:
        for sm in _sr.finditer(op):
            base, sign, val = sm.group(1), sm.group(2), sm.group(3)
            disp = 0 if val is None else (int(val, 16) if val.lower().startswith("0x") else int(val, 10))
            if sign == "-":
                disp = -disp
            fn1_slots.setdefault((base, disp), []).append(a)
    print("FUNC1 [ebp/esp] slots:", sorted((k, [hx(x) for x in v]) for k, v in fn1_slots.items()))
    print("FUNC1 direct call targets:", [hx(v) for a, b, m, op, ok in fn1 if m == "call" for v in imm_addrs(op)])
else:
    print("FUNC1: no ret found")
print("BODY bytes (concat):", body_bytes)
print("BODY byte length:", len(body_bytes) // 2)
print("BODY first 3 bytes:", body_bytes[:6])
print("BODY PE byte mismatch count:", mismatch)

# ---------------- argument slot extraction ----------------
slot_re = re.compile(r"\[(ebp|esp)(?:\s*([\+\-])\s*(0x[0-9a-fA-F]+|\d+))?\]")
def slots(op):
    out = []
    for mm in slot_re.finditer(op):
        base, sign, val = mm.group(1), mm.group(2), mm.group(3)
        if val is None:
            disp = 0
        else:
            disp = int(val, 16) if val.lower().startswith("0x") else int(val, 10)
            if sign == "-":
                disp = -disp
        out.append((base, disp))
    return out

body_slots = {}
for a, b, m, op, ok in body:
    for s in slots(op):
        body_slots.setdefault(s, []).append(a)
print("BODY [ebp/esp] slot references:", sorted((k, [hx(x) for x in v]) for k, v in body_slots.items()))

# ---------------- (2) indirect call-site contexts ----------------
for site in SITES:
    print("\n=== (2) CONTEXT 16 INSTRUCTIONS ENDING AT %s ===" % hx(site))
    if site not in insn:
        print("site absent from TSV")
        continue
    idx = order.index(site)
    st = max(0, idx - 15)
    ss = {}
    for a in order[st:idx + 1]:
        b, m, op = insn[a]
        emit(a, b, m, op)
        for s in slots(op):
            ss.setdefault(s, []).append(a)
    print("slots referenced at site:", sorted((k, [hx(x) for x in v]) for k, v in ss.items()))

# ---------------- (3) references to TARGET ----------------
print("\n=== (3) REFERENCES TO 0x7c8d20 ===")
print("call instructions decoded to target:", len(call_target))
for a in sorted(call_target):
    emit(a, *call_target[a][:3], "source=%s" % call_target[a][3])
print("jmp instructions decoded to target:", len(jmp_target))
for a in sorted(jmp_target):
    emit(a, *jmp_target[a][:3], "source=%s" % jmp_target[a][3])
print("rows with literal 0x7c8d20 in operands:", len(literal_rows))
for a in sorted(literal_rows):
    emit(a, *literal_rows[a])
print("push instructions of target:", len(push_hits))
for a in sorted(push_hits):
    emit(a, *push_hits[a], "KNOWN" if a in KNOWN_PUSH else "")

# exclude self-relative false positives: any ref originating inside body span
body_addrs = set(x[0] for x in body)
self_refs = sorted(body_addrs & (set(call_target) | set(jmp_target) | set(literal_rows)))
print("self-originating refs inside body (excluded from external count):", [hx(x) for x in self_refs])

# raw 4-byte LE occurrences in the PE file
pat = bytes.fromhex("208d7c00")
raw_hits = []
pos = 0
while True:
    i = FB.find(pat, pos)
    if i < 0:
        break
    va, sec = off_to_va(i)
    raw_hits.append((i, sec, va))
    pos = i + 1
print("raw LE 20 8d 7c 00 occurrences in PE:", len(raw_hits))
for i, sec, va in raw_hits[:300]:
    print("  fileoff", hx(i), "section", sec, "mapped VA", hx(va),
          "inside_body" if va in body_addrs else "")
if len(raw_hits) > 300:
    print("  ... truncated to first 300 occurrences")

# ---------------- (4) symbols ----------------
print("\n=== (4) SYMBOL LOOKUPS ===")
sym = json.load(open(SYM, "r", encoding="utf-8", errors="replace"))
print("symbol top-level keys:", list(sym.keys())[:30])

def variants(v):
    s = "%08x" % v
    return {s, s.lower(), s.upper(), s.lstrip("0") or "0", hx(v), hx(v).upper()}

def locate(obj, targets):
    res = []
    def walk(o, path, parent_name):
        if isinstance(o, dict):
            nm = None
            for k, v in o.items():
                if str(k).lower() in ("name", "symbol", "label", "function") and isinstance(v, str):
                    nm = v
            for k, v in o.items():
                if isinstance(v, str):
                    t = v.strip()
                    if t.lower().startswith("0x"):
                        t = t[2:]
                    if t in targets or t.upper() in targets or (t.lstrip("0") or "0").lower() in targets:
                        ctx = {kk: (vv if not isinstance(vv, (dict, list)) else "<%s>" % type(vv).__name__)
                               for kk, vv in o.items()}
                        res.append((path + "." + str(k), v, nm, ctx))
                else:
                    walk(v, path + "." + str(k), nm)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                if isinstance(v, str):
                    t = v.strip()
                    if t.lower().startswith("0x"):
                        t = t[2:]
                    if t in targets or t.upper() in targets or (t.lstrip("0") or "0").lower() in targets:
                        res.append((path + "[%d]" % i, v, None, None))
                else:
                    walk(v, path + "[%d]" % i, parent_name)
    walk(obj, "", None)
    return res

def report_symbol(v, label):
    hits = locate(sym, variants(v))
    print("SYMBOL %s %s: %s" % (label, hx(v), [h[2] or h[1] for h in hits] if hits else "NONE"))
    for h in hits[:5]:
        print("   path=%s value=%s name=%s ctx=%s" % h)
    return hits

report_symbol(TARGET, "entry")
# direct call targets inside body
direct = set()
for a, b, m, op, ok in body:
    if m == "call":
        for v in imm_addrs(op):
            if v != TARGET:
                direct.add(v)
        if len(b) >= 10 and b[:2] == "e8":
            disp = struct.unpack("<i", bytes.fromhex(b[2:10]))[0]
            direct.add((a + len(b) // 2 + disp) & 0xffffffff)
print("direct call targets inside body:", [hx(x) for x in sorted(direct)])
for v in sorted(direct):
    report_symbol(v, "calltarget")

# ---------------- (5) controls ----------------
print("\n=== (5) CONTROLS ===")
pc1_pe = raw3 is not None and raw3.hex() == "558bec"
# prologue spans two TSV rows: 55 (push ebp) + 8bec (mov ebp,esp)
pc1_tsv = (len(body) >= 2 and body[0][1].lower() == "55" and body[1][1].lower() == "8bec")
print("CTRL+1 prologue 55 8bec at target: pe=%s tsv=%s" % (pc1_pe, pc1_tsv))
# Card cites 0x4015d2 / 0x734e93 as the CALL sites into 0x7c8e25; the actual
# push of 0x7c8d20 is at 0x4015c3 / 0x734e89. Verify both relationships.
call_sites = (0x4015d2, 0x734e93)
push_sites = (0x4015c3, 0x734e89)
for k in call_sites:
    r = insn.get(k)
    print("CTRL+2 call-site %s: row=%s" % (hx(k), r))
for k in push_sites:
    r = insn.get(k)
    print("CTRL+2 push-site %s: row=%s push_of_target=%s" % (hx(k), r, k in push_hits))
pc2 = (all(k in push_hits for k in push_sites) and
       all(insn.get(k, (None, "", ""))[1] == "call" and
           0x7c8e25 in imm_addrs(insn.get(k, (None, "", ""))[2]) for k in call_sites))
print("CTRL+2 known call sites plus pushes verified:", pc2)
# function-start evidence for the fake address: a real function start must be
# preceded by alignment/no prior byte ownership. The TSV has a row at every
# byte, so mere row presence is NOT function-start evidence; instead check for
# an E8/E9 rel32 call target or an absolute push of FAKE, which we do below.
fake_funstart = False   # no independent function-start oracle in TSV; see below
print("CTRL- fake %s raw TSV row exists (expected, not a function-start oracle): %s" %
      (hx(FAKE), insn.get(FAKE)))
print("CTRL- fake %s call/jmp target hits: %d %s" %
      (hx(FAKE), len(fake_call), [hx(x) for x in sorted(fake_call)]))
print("CTRL- fake %s literal operand rows: %d %s" %
      (hx(FAKE), len(fake_literal), [hx(x) for x in sorted(fake_literal)]))
nc = (not fake_funstart) and len(fake_call) == 0 and len(fake_literal) == 0
print("CTRL- negative control clean:", nc)

# ---------------- (6) selfcheck ----------------
print("\n=== (6) SELFCHECK ===")
print("cited address count:", len(cited))
print("PE byte mismatch count (body):", mismatch)
print("body instruction count:", len(body))
print("body ret boundaries:", ret_count)
print("CTRL+1:", pc1_pe and pc1_tsv, "CTRL+2:", pc2, "CTRL-:", nc)
# Verdict uses FUNC1 (entry to first ret), not the over-extended 3-ret window.
_f1 = locals().get("fn1", body)
_f1_slots = {}
_sr2 = re.compile(r"\[(ebp|esp)(?:\s*([\+\-])\s*(0x[0-9a-fA-F]+|\d+))?\]")
for a, b, m, op, ok in _f1:
    for sm in _sr2.finditer(op):
        base, sign, val = sm.group(1), sm.group(2), sm.group(3)
        disp = 0 if val is None else (int(val, 16) if val.lower().startswith("0x") else int(val, 10))
        if sign == "-":
            disp = -disp
        _f1_slots.setdefault((base, disp), []).append(a)
coherent = len(_f1) >= 3 and any(x[2].startswith("ret") for x in _f1) and mismatch == 0 and pc1_pe and pc1_tsv
consumes = len(_f1_slots) > 0
print("coherent callable body:", coherent, "consumes stack slots:", consumes,
      "slots:", sorted(_f1_slots.keys()))
if coherent and consumes:
    print("BODY_VERDICT_CANDIDATE: REAL_FUNCTION")
elif not coherent:
    print("BODY_VERDICT_CANDIDATE: OPAQUE_CONSTANT")
else:
    print("BODY_VERDICT_CANDIDATE: UNDETERMINED")
print("\n=== END EVIDENCE ===")
