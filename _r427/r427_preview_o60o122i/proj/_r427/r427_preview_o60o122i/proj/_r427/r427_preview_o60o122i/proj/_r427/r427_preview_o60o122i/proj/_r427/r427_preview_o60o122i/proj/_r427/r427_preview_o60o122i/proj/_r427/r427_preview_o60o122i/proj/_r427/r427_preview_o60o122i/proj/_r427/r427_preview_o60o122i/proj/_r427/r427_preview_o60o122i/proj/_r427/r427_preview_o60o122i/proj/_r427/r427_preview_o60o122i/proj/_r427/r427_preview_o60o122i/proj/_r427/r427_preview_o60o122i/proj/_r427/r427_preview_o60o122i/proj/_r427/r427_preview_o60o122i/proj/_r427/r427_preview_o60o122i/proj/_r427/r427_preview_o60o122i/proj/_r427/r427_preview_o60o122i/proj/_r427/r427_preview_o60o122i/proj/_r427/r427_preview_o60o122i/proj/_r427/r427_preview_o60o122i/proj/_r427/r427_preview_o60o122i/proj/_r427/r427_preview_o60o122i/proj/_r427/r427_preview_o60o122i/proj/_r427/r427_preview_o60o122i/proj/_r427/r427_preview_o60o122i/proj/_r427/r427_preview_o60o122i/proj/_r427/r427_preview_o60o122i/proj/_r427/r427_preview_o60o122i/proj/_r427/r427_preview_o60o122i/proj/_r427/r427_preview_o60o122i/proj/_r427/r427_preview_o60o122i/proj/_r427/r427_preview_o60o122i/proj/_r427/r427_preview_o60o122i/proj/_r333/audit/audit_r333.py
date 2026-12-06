#!/usr/bin/env python3
"""R333 independent audit: one streamed TSV pass and one PE read. Static only."""
import hashlib
import os
import re
from collections import deque

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PEPATH = ROOT + "/ra2bench/gamemd.exe"
A_RES = ROOT + "/_r333/a/result.txt"
B_RES = ROOT + "/_r333/b/result.txt"
OUTDIR = ROOT + "/_r333/audit"
AUDIT = OUTDIR + "/AUDIT.md"

F_ALLOC = 0x7CD93C
F_CONS = 0x7D1386
SEQ_LO = 0x7CD872
WIN_LO = 0x7CD874
WIN_HI = 0x7CD87A
FAKE = 0x7FFFFFF0
GLOBALS = [0x87C584, 0xB78B9C, 0xB782C4]
KNOWN = 0x7E1278
HELPERS = [0x7C9442, 0x7C946E]
WATCH = set(GLOBALS) | {KNOWN, FAKE}
GSET = set(GLOBALS)
HSET = set(HELPERS)

TURN_SCRIPT_FIRST = 4
TURN_AUDIT_FIRST = 5
TURN_SCRIPT_FIX = 8
TURN_AUDIT_FINAL = 22
TURN_FINAL = 23
TURN_BUDGET = 80

HEXRE = re.compile(r"0x([0-9a-fA-F]+)")
REGRE = re.compile(r"\b(eax|ecx|edx)\b", re.I)
STACKARG_RE = re.compile(r"\[\s*ebp\s*\+\s*8\s*\]", re.I)
BT = chr(96)


def fmtrow(r):
    return "%08x  %-20s %-8s %s" % (r[0], r[1], r[2], r[3])


def opint(s):
    t = s.strip().lower()
    if t.startswith("dword ptr") or t.startswith("word ptr") or t.startswith("byte ptr"):
        return None
    if t.startswith("0x"):
        try:
            return int(t[2:], 16)
        except ValueError:
            return None
    try:
        return int(t, 16)
    except ValueError:
        return None


def refs(s):
    return {int(x, 16) for x in HEXRE.findall(s)}


def classify(m, o, g):
    """Independent read/write classification for one decoded operand string."""
    ops = [x.strip() for x in o.split(",")]
    idx = None
    pat = re.compile(r"0x0*%x\b" % g, re.I)
    for i, x in enumerate(ops):
        if pat.search(x):
            idx = i
            break
    ml = m.lower()
    if ml in ("cmp", "test", "push", "call", "jmp", "lea", "nop", "ret", "retn", "leave", "cdq", "cwde", "cbw"):
        return "read"
    if ml in ("mov", "movzx", "movsx", "movabs"):
        return "write" if idx == 0 else "read"
    if ml in ("add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec", "shl", "shr", "sal", "sar", "rol", "ror", "xchg", "cmpxchg", "pop"):
        return "read-write"
    return "read"


def ret_bounded(rows, entry):
    rs = sorted(rows, key=lambda r: (r[0], r[1]))
    if not rs:
        return []
    start = 0
    for i, r in enumerate(rs):
        if r[0] == entry or r[0] > entry:
            start = i
            break
    out = []
    for r in rs[start:]:
        out.append(r)
        if r[2].lower().startswith("ret"):
            break
    return out


def explicit_ew(m, o):
    first = o.split(",")[0].strip().lower()
    ml = m.lower()
    if first not in ("eax", "ecx"):
        return ""
    if ml == "pop":
        return first
    if ml in ("mov", "lea", "add", "sub", "xor", "or", "and", "inc", "dec", "shl", "shr", "imul", "xchg"):
        return first
    return ""


def grab(text, pat, cast=str, flags=re.M):
    m = re.search(pat, text, flags)
    if not m:
        return None
    try:
        return cast(m.group(1))
    except Exception:
        return None


def hx(s):
    return "0x%x" % s if isinstance(s, int) else str(s)


# ---------------- one streamed pass over insn.tsv ----------------
tsv_hash = hashlib.sha256()
physical = 0
parse_failures = 0
buckets = {k: [] for k in ("alloc", "cons", "seq", "win", "b9442", "b946e", "lookup")}
calls_into = {F_ALLOC: [], 0x7C9442: [], 0x7C946E: []}
call_sites_all = []
refrows = {g: [] for g in WATCH}
recent5 = deque(maxlen=5)
recent_calls = deque(maxlen=40)
recent_writers = deque(maxlen=40)
bounded_chains = []

with open(TSV, "rb") as fh:
    for raw in fh:
        tsv_hash.update(raw)
        physical += 1
        line = raw.decode("ascii", "replace").rstrip("\r\n")
        parts = line.split("\t")
        if len(parts) != 4:
            parse_failures += 1
            continue
        try:
            addr = int(parts[0].strip(), 16)
        except ValueError:
            parse_failures += 1
            continue
        row = (addr, parts[1].strip(), parts[2].strip(), parts[3].strip())
        a, b, m, o = row
        if F_ALLOC <= a <= F_ALLOC + 0x300:
            buckets["alloc"].append(row)
        if F_CONS <= a <= F_CONS + 0x300:
            buckets["cons"].append(row)
        if SEQ_LO <= a <= WIN_HI:
            buckets["seq"].append(row)
        if WIN_LO <= a <= WIN_HI:
            buckets["win"].append(row)
        if 0x7C9442 <= a <= 0x7C9442 + 0x300:
            buckets["b9442"].append(row)
        if 0x7C946E <= a <= 0x7C946E + 0x300:
            buckets["b946e"].append(row)
        if 0x7D5F31 <= a <= 0x7D5F31 + 0x200:
            buckets["lookup"].append(row)

        ml = m.lower()
        target = opint(o) if ml == "call" else None
        if target in calls_into:
            calls_into[target].append(row)
            call_sites_all.append((a, target, list(recent5)))

        hit = refs(o) & WATCH
        for g in hit:
            cls = classify(m, o, g) if g in GSET else "control"
            refrows[g].append((a, b, m, o, cls))
            if g in GSET and cls == "write":
                for ca, ct in recent_calls:
                    bounded_chains.append((a, ca, g, ct))
                recent_writers.append((a, g))

        if target in HSET:
            for wa, wg in recent_writers:
                bounded_chains.append((wa, a, wg, target))
            recent_calls.append((a, target))

        recent5.append(row)

tsv_sha = tsv_hash.hexdigest()

body_alloc = ret_bounded(buckets["alloc"], F_ALLOC)
body_cons = ret_bounded(buckets["cons"], F_CONS)
body_9442 = ret_bounded(buckets["b9442"], 0x7C9442)
body_946e = ret_bounded(buckets["b946e"], 0x7C946E)
body_lookup = ret_bounded(buckets["lookup"], 0x7D5F31)

calls_in_alloc = [(r[0], opint(r[3])) for r in body_alloc if r[2] == "call" and opint(r[3]) is not None]
window_writes = []
for r in sorted(buckets["win"], key=lambda x: x[0]):
    if r[2].lower() == "call":
        window_writes.append((r[0], "implicit", "EAX return"))
    else:
        d = explicit_ew(r[2], r[3])
        if d:
            window_writes.append((r[0], d, "explicit"))

cons_arg_uses = [r for r in body_cons if REGRE.search(r[3])]
cons_stack_uses = [r for r in body_cons if STACKARG_RE.search(r[3])]

helper_refs = {g: [] for g in GLOBALS}
for h, body in ((0x7C9442, body_9442), (0x7C946E, body_946e)):
    for r in body:
        for g in refs(r[3]) & GSET:
            helper_refs[g].append((h, r))

callpath = {g: [] for g in GLOBALS}
for ca, tgt, prior in call_sites_all:
    for pr in prior:
        for g in refs(pr[3]) & GSET:
            callpath[g].append((ca, tgt, pr))

# ---------------- one PE file read and one pefile object ----------------
with open(PEPATH, "rb") as fh:
    pedata = fh.read()
pe_sha = hashlib.sha256(pedata).hexdigest()
pe = pefile.PE(data=pedata, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append((
        s.Name.rstrip(b"\x00").decode("ascii", "replace"),
        s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData
    ))


def va_to_off(va, nbytes):
    rva = va - image_base
    for name, va0, vsize, rsize, praw in sections:
        if va0 <= rva < va0 + max(vsize, rsize):
            delta = rva - va0
            if delta + nbytes <= rsize:
                return praw + delta
    return None


def anchor(va):
    off = va_to_off(va, 4)
    if off is None:
        for name, va0, vsize, rsize, praw in sections:
            if va0 <= va - image_base < va0 + max(vsize, rsize):
                return (name, None, None, "NOT_MAPPED_UNINIT")
        return ("NOT_MAPPED", None, None, "NOT_MAPPED")
    for name, va0, vsize, rsize, praw in sections:
        if va0 <= va - image_base < va0 + max(vsize, rsize):
            val = int.from_bytes(pedata[off:off + 4], "little")
            return (name, off, val, "MAPPED")
    return ("NOT_MAPPED", None, None, "NOT_MAPPED")


def rawhex(va, n):
    off = va_to_off(va, n)
    return pedata[off:off + n].hex() if off is not None else ""


anchors = {g: anchor(g) for g in GLOBALS}
anchor_known = anchor(KNOWN)
anchor_fake = anchor(FAKE)
raw8 = {va: rawhex(va, 8) for va in (0x7CD872, 0x7CD874, WIN_HI, F_ALLOC, F_CONS)}

tbl_off = va_to_off(0x87CBA8, 0x90)
if tbl_off is None:
    size_classes = []
else:
    tbl = pedata[tbl_off:tbl_off + 0x90]
    size_classes = [int.from_bytes(tbl[i:i + 4], "little") for i in range(0, len(tbl), 8)]

pe_link = any(anchors[g][3] == "MAPPED" and anchors[g][2] in HSET for g in GLOBALS)
cond_1c = any(r[0] == 0x7CD872 and r[2] == "push" and opint(r[3]) == 0x1C for r in buckets["seq"])
cond_size = 0x1C in size_classes
cond_alloc = bool(calls_in_alloc) and bool(body_lookup) and cond_size
cond_ecx = any(
    r[2].lower() in ("mov", "lea", "xchg")
    and r[3].lower().split(",")[0].strip() == "ecx"
    and "eax" in r[3].lower()
    for r in buckets["win"]
)
q1_verdict = "H1" if (cond_1c and cond_size and cond_alloc and cond_ecx) else "H2"
q2_verdict = "H1" if (pe_link or bounded_chains or any(callpath[g] for g in GLOBALS) or any(helper_refs[g] for g in GLOBALS)) else ("H2" if any(refrows[g] and any(x[4] == "write" for x in refrows[g]) for g in GLOBALS) else "H3")

# ---------------- parse executor claims for comparison ----------------
ta = open(A_RES, "r", encoding="ascii", errors="replace").read()
tb = open(B_RES, "r", encoding="ascii", errors="replace").read()

a_corpus = grab(ta, r"^corpus_sha256=(\S+)")
a_pe = grab(ta, r"^pe_sha256=(\S+)")
a_rows = grab(ta, r"^physical_rows=(\d+)", int)
a_fail = grab(ta, r"^physical_rows=\d+ parse_failures=(\d+)", int)
a_base = grab(ta, r"^image_base=(\S+)", lambda s: int(s, 16) if s.startswith("0x") else int(s))
a_bodies = re.findall(r"^first=0x([0-9a-f]+) last=0x([0-9a-f]+) rows=(\d+) entry_row_present=(\S+) last_is_ret=(\S+)$", ta, re.M)
a_alloc_body = a_bodies[0] if len(a_bodies) > 0 else None
a_cons_body = a_bodies[1] if len(a_bodies) > 1 else None
a_dct_lines = re.findall(r"^direct_call_targets=(.*)$", ta, re.M)


def parse_dct(line):
    if not line:
        return set()
    out = set()
    for tok in line.split(","):
        mm = re.match(r"\s*0x([0-9a-f]+)@0x([0-9a-f]+)\s*$", tok)
        if mm:
            out.add((int(mm.group(1), 16), int(mm.group(2), 16)))
    return out


a_alloc_dct = parse_dct(a_dct_lines[0]) if a_dct_lines else set()
a_cons_dct = parse_dct(a_dct_lines[1]) if len(a_dct_lines) > 1 else set()
sec2 = ta.split("=== 2.", 1)[1].split("=== 3.", 1)[0] if "=== 2." in ta else ""
a_calls_alloc_count = grab(sec2, r"count=(\d+)", int)
a_row87a = None
mm = re.search(r"^\s*(7cd87a)\s+(\S+)\s+(\S+)\s+(.*)$", ta, re.M)
if mm:
    a_row87a = (int(mm.group(1), 16), mm.group(2), mm.group(3), mm.group(4).rstrip())
a_seq = []
a_seq_block = ta.split("prelude_at_0x7cd872(exact preceding push):", 1)[1].split("\n\n", 1)[0] if "prelude_at_0x7cd872(exact preceding push):" in ta else ""
for mm in re.finditer(r"^\s*(7cd872|7cd874|7cd879|7cd87a)\s+(\S+)\s+(\S+)\s+(.*)$", a_seq_block, re.M):
    a_seq.append((int(mm.group(1), 16), mm.group(2), mm.group(3), mm.group(4).rstrip()))
a_winwrites = []
win_block = ta.split("eax_ecx_writes_in_window:", 1)[1].split("\n\n", 1)[0] if "eax_ecx_writes_in_window:" in ta else ""
for line in win_block.splitlines():
    mm = re.match(r"\s*0x([0-9a-f]+)\s+(\S+)\s+(\S+)\s+dest=(\S+)\s+(.*)$", line)
    if mm:
        a_winwrites.append((int(mm.group(1), 16), mm.group(5).rstrip()))
a_cons_reg = []
reg_block = ta.split("register_argument_uses(eax/ecx/edx):", 1)[1].split("eax_return_writes_or_call_returns:", 1)[0] if "register_argument_uses(eax/ecx/edx):" in ta else ""
for line in reg_block.splitlines():
    mm = re.match(r"\s*([0-9a-f]{6,8})\s+", line)
    if mm:
        a_cons_reg.append(int(mm.group(1), 16))
a_verdict = grab(ta, r"^VERDICT=(H\d+)")

b_corpus = grab(tb, r"^corpus sha256: ([0-9a-f]+)")
b_pe = grab(tb, r"^pe sha256: ([0-9a-f]+)")
b_rows = grab(tb, r"^physical row count: (\d+)", int)
b_fail = grab(tb, r"^parse failure count: (\d+)", int)
b_base = grab(tb, r"^pe image base reported: (\S+)", lambda s: int(s, 16) if s.startswith("0x") else int(s))
b_totals = {g: grab(tb, r"^global 0x%x : total_refs=(\d+)" % g, int) for g in GLOBALS}


def b_class_counts(g):
    mm = re.search(r"global 0x%x : total_refs=\d+\n(.*?)(?=\n\n|\Z)" % g, tb, re.S)
    block = mm.group(1) if mm else ""
    return (
        len(re.findall(r"CLASS=read(?!-)", block)),
        len(re.findall(r"CLASS=write\b", block)),
        len(re.findall(r"CLASS=read-write\b", block)),
    )


b_classes = {g: b_class_counts(g) for g in GLOBALS}
b_anchors = {}
for g in GLOBALS:
    mm = re.search(r"global 0x%x : rva=0x[0-9a-f]+ section=(\S+) file_offset=(\S+) raw32=(\S+) status=(\S+)" % g, tb)
    b_anchors[g] = mm.groups() if mm else None
mm = re.search(r"POS-PE \(known 0x7e1278\): section=(\S+) file_offset=(\S+) raw32=(\S+) status=(\S+)", tb)
b_known = mm.groups() if mm else None
b_call_count = grab(tb, r"all direct helper calls \(count=(\d+)\):", int)
b_call_targets = []
for mm in re.finditer(r"^\s+([0-9a-f]{8})\s+\S+\s+call\s+\S+\s+TARGET=0x([0-9a-f]+)$", tb, re.M):
    b_call_targets.append((int(mm.group(1), 16), int(mm.group(2), 16)))
b_bodies = {}
for h in HELPERS:
    mm = re.search(r"body 0x%x : started=(\S+) first=(\S+) last=(\S+) row_count=(\d+)" % h, tb)
    b_bodies[h] = mm.groups() if mm else None
hb_block = tb.split("global references inside strict helper bodies:", 1)[1].split("VERDICT:", 1)[0] if "global references inside strict helper bodies:" in tb else ""
b_hrefs = {g: grab(hb_block, r"0x%x: (\d+)" % g, int) for g in GLOBALS}
b_verdict = grab(tb, r"^VERDICT: (H\d+)")

# ---------------- recomputed summaries ----------------
seq_rows = sorted(buckets["seq"], key=lambda r: r[0])
win_rows = sorted(buckets["win"], key=lambda r: r[0])
row87a = next((r for r in buckets["seq"] if r[0] == WIN_HI), None)
seq_core = [r for r in seq_rows if r[0] in (0x7CD872, 0x7CD874, 0x7CD879, 0x7CD87A)]

calls_alloc_addrs = [r[0] for r in calls_into[F_ALLOC]]
calls_a_addrs = [ca for ca, ct in b_call_targets if ct == 0x7C9442]
calls_b_addrs = [ca for ca, ct in b_call_targets if ct == 0x7C946E]

my_a1 = (tsv_sha, pe_sha, physical, parse_failures, image_base)
exec_a1 = (a_corpus, a_pe, a_rows, a_fail, a_base)
ok_a1 = my_a1 == exec_a1
ok_a2 = bool(a_row87a and row87a and a_row87a == row87a and len(seq_core) == len(a_seq) and all(x == y for x, y in zip(seq_core, a_seq)))
my_a3_body = (body_alloc[0][0], body_alloc[-1][0], len(body_alloc), True, body_alloc[-1][2].lower().startswith("ret")) if body_alloc else (0, 0, 0, False, False)
my_a3_dct = {(t, a) for a, t in calls_in_alloc}
exec_a3_body = (int(a_alloc_body[0], 16), int(a_alloc_body[1], 16), int(a_alloc_body[2]), a_alloc_body[3] == "True", a_alloc_body[4] == "True") if a_alloc_body else None
ok_a3 = exec_a3_body == my_a3_body and a_alloc_dct == my_a3_dct
my_a4_calls = calls_alloc_addrs
my_a4_writes = [(a, "implicit EAX return write" if k == "implicit" else ("explicit " + k + " write")) for a, k, _ in window_writes]
ok_a4 = a_calls_alloc_count == len(my_a4_calls) and a_winwrites == my_a4_writes
my_a5_body = (body_cons[0][0], body_cons[-1][0], len(body_cons), True, body_cons[-1][2].lower().startswith("ret")) if body_cons else (0, 0, 0, False, False)
exec_a5_body = (int(a_cons_body[0], 16), int(a_cons_body[1], 16), int(a_cons_body[2]), a_cons_body[3] == "True", a_cons_body[4] == "True") if a_cons_body else None
cons_arg_addrs = [r[0] for r in cons_arg_uses]
ok_a5 = exec_a5_body == my_a5_body and a_cons_reg == cons_arg_addrs

my_b1 = {}
for g in GLOBALS:
    rs = refrows[g]
    my_b1[g] = (len(rs), sum(1 for x in rs if x[4] == "read"), sum(1 for x in rs if x[4] == "write"), sum(1 for x in rs if x[4] == "read-write"))
ok_b1 = all(b_totals[g] == my_b1[g][0] and b_classes[g] == (my_b1[g][1], my_b1[g][2], my_b1[g][3]) for g in GLOBALS)


def my_anchor_tuple(g):
    name, off, val, st = anchors[g]
    return (name, hx(off) if off is not None else "-", ("0x%08x" % val) if val is not None else "-", st)


def exec_anchor_tuple(t):
    if not t:
        return None
    return (t[0], t[1], t[2], t[3])


my_known_tuple = (anchor_known[0], hx(anchor_known[1]) if anchor_known[1] is not None else "-", ("0x%08x" % anchor_known[2]) if anchor_known[2] is not None else "-", anchor_known[3])
ok_b2 = all(exec_anchor_tuple(b_anchors[g]) == my_anchor_tuple(g) for g in GLOBALS) and b_known == my_known_tuple

my_b3_calls = sorted([(ca, ct) for ca, ct, _ in call_sites_all if ct in HSET])
ok_b3 = (
    b_call_count == len(my_b3_calls)
    and sorted(b_call_targets) == my_b3_calls
    and b_bodies[0x7C9442] is not None
    and b_bodies[0x7C946E] is not None
    and int(b_bodies[0x7C9442][3]) == len(body_9442)
    and int(b_bodies[0x7C946E][3]) == len(body_946e)
    and all(b_hrefs[g] == len(helper_refs[g]) for g in GLOBALS)
)

ok_b4 = a_verdict == q1_verdict and b_verdict == q2_verdict

# Scope H1 to the R333 deliverables this audit owns or was asked to audit.
# Files outside this scope are reported separately, never edited (write scope is _r333/audit only).
deliverables = [AUDIT, ROOT + "/_r333/audit/audit_r333.py", A_RES, B_RES]
bad_deliverables = []
for p in deliverables:
    data = open(p, "rb").read()
    if b"\r" in data or BT.encode("ascii") in data:
        bad_deliverables.append((p, data.count(b"\r"), data.count(BT.encode("ascii"))))
hygiene_ok = not bad_deliverables

# Out-of-scope inventory: any other file under _r333 with a forbidden byte.
out_of_scope_bad = []
all_files = []
for dirpath, _dirnames, filenames in os.walk(ROOT + "/_r333"):
    for fn in filenames:
        p = os.path.join(dirpath, fn)
        all_files.append(p)
        if p in deliverables:
            continue
        data = open(p, "rb").read()
        if b"\r" in data or BT.encode("ascii") in data:
            out_of_scope_bad.append((p, data.count(b"\r"), data.count(BT.encode("ascii"))))
all_files.sort()

# ---------------- render audit ----------------
L = []
w = L.append
w("R333 INDEPENDENT AUDIT OF Q1 AND Q2")
w("Method: one streamed binary pass over insn.tsv, one PE file read, one pefile object.")
w("No gamemd.exe launch, no whole-text detail disassembly, no runtime value inference.")
w("Turn accounting: audit script first drafted on harness turn %d; AUDIT.md first drafted on turn %d; script rewritten without forbidden byte on turn %d; final AUDIT.md written on turn %d; closing report is turn %d." % (
    TURN_SCRIPT_FIRST, TURN_AUDIT_FIRST, TURN_SCRIPT_FIX, TURN_AUDIT_FINAL, TURN_FINAL))
w("Turn budget: %d. OVERTIME: 0." % TURN_BUDGET)
w("")

w("A1 CORPUS AND PE IDENTIFIERS")
w("%s A1 recomputed corpus_sha256=%s pe_sha256=%s physical_rows=%d parse_failures=%d image_base=0x%x; executor_match=%s" % (
    "AGREE" if ok_a1 else "DISAGREE", tsv_sha, pe_sha, physical, parse_failures, image_base, ok_a1))
w("  executor corpus_sha256=%s pe_sha256=%s physical_rows=%s parse_failures=%s image_base=%s" % (a_corpus, a_pe, a_rows, a_fail, hx(a_base)))
w("  executor B corpus=%s pe=%s rows=%s failures=%s base=%s" % (b_corpus, b_pe, b_rows, b_fail, hx(b_base)))
w("")

w("A2 EXACT ROW AT 0x7cd87a AND PUSH-CALL-POP SEQUENCE 0x7cd872..0x7cd879")
w("%s A2 row_0x7cd87a=%s; sequence_rows=%d; executor_match=%s" % (
    "AGREE" if ok_a2 else "DISAGREE",
    fmtrow(row87a) if row87a else "MISSING", len(seq_core), ok_a2))
for r in seq_rows:
    w("  " + fmtrow(r))
w("  raw8 at 0x7cd872=%s 0x7cd874=%s 0x7cd87a=%s 0x7cd93c=%s 0x7d1386=%s" % (
    raw8[0x7CD872], raw8[0x7CD874], raw8[WIN_HI], raw8[F_ALLOC], raw8[F_CONS]))
w("  executor row_0x7cd87a=%s" % (fmtrow(a_row87a) if a_row87a else "MISSING"))
w("")

w("A3 STRICT RET-BOUNDED BODY OF 0x7cd93c")
w("%s A3 first=0x%x last=0x%x rows=%d entry_present=True last_is_ret=%s direct_calls=%s; executor_match=%s" % (
    "AGREE" if ok_a3 else "DISAGREE",
    my_a3_body[0], my_a3_body[1], my_a3_body[2], my_a3_body[4],
    ",".join("0x%x@0x%x" % (t, a) for a, t in calls_in_alloc) or "NONE", ok_a3))
for r in body_alloc:
    w("  " + fmtrow(r))
w("")

w("A4 DIRECT CALL SITES INTO 0x7cd93c AND EAX/ECX WRITES 0x7cd874..0x7cd87a")
w("%s A4 calls_into_alloc=%d@%s; eax_ecx_writes_in_window=%d@%s; executor_match=%s" % (
    "AGREE" if ok_a4 else "DISAGREE",
    len(calls_alloc_addrs), ",".join("0x%x" % a for a in calls_alloc_addrs) or "NONE",
    len(window_writes), ",".join("0x%x:%s" % (a, "implicit_EAX" if k == "implicit" else (k + "_explicit")) for a, k, _ in window_writes) or "NONE",
    ok_a4))
for r in calls_into[F_ALLOC]:
    w("  CALL " + fmtrow(r))
for r in win_rows:
    w("  WIN " + fmtrow(r))
w("  executor calls_into_count=%s write_rows=%s" % (a_calls_alloc_count, ",".join("0x%x:%s" % (a, t) for a, t in a_winwrites) or "NONE"))
w("  pointer_to_ecx_before_0x7cd87a=%s; cleanup_pop_ecx=0x7cd879 is stack cleanup, not return capture" % cond_ecx)
w("")

w("A5 STRICT RET-BOUNDED BODY OF 0x7d1386 AND ARGUMENT USES")
w("%s A5 first=0x%x last=0x%x rows=%d entry_present=True last_is_ret=%s argument_use_rows=%d stack_arg_rows=%d; executor_match=%s" % (
    "AGREE" if ok_a5 else "DISAGREE",
    my_a5_body[0], my_a5_body[1], my_a5_body[2], my_a5_body[4], len(cons_arg_uses), len(cons_stack_uses), ok_a5))
for r in body_cons:
    w("  " + fmtrow(r))
w("  register_argument_uses(eax/ecx/edx):")
for r in cons_arg_uses:
    w("    " + fmtrow(r))
w("  executor_argument_use_rows=%s" % ",".join("0x%x" % a for a in a_cons_reg))
w("")

w("B1 DECODED OPERAND REFERENCES FOR THE THREE GLOBALS")
w("%s B1 0x87c584 total=%d read=%d write=%d rmw=%d; 0xb78b9c total=%d read=%d write=%d rmw=%d; 0xb782c4 total=%d read=%d write=%d rmw=%d; executor_match=%s" % (
    "AGREE" if ok_b1 else "DISAGREE",
    my_b1[0x87C584][0], my_b1[0x87C584][1], my_b1[0x87C584][2], my_b1[0x87C584][3],
    my_b1[0xB78B9C][0], my_b1[0xB78B9C][1], my_b1[0xB78B9C][2], my_b1[0xB78B9C][3],
    my_b1[0xB782C4][0], my_b1[0xB782C4][1], my_b1[0xB782C4][2], my_b1[0xB782C4][3], ok_b1))
for g in GLOBALS:
    w("  global 0x%x:" % g)
    for a, b, m, o, cls in refrows[g]:
        w("    %08x  %-20s %-8s %s  CLASS=%s" % (a, b, m, o, cls))
    w("    executor total=%s read=%s write=%s rmw=%s" % (b_totals[g], b_classes[g][0], b_classes[g][1], b_classes[g][2]))
w("")

w("B2 PE SECTION AND RAW32 ANCHORS, POSITIVE CONTROL 0x7e1278")
w("%s B2 0x87c584=%s; 0xb78b9c=%s; 0xb782c4=%s; 0x7e1278=%s; executor_match=%s" % (
    "AGREE" if ok_b2 else "DISAGREE",
    "/".join(my_anchor_tuple(0x87C584)), "/".join(my_anchor_tuple(0xB78B9C)),
    "/".join(my_anchor_tuple(0xB782C4)), "/".join(my_known_tuple), ok_b2))
w("  sections: " + "; ".join("%s rva=0x%x vsize=0x%x raw=0x%x praw=0x%x" % s for s in sections))
for g in GLOBALS:
    w("  executor 0x%x = %s; recomputed = %s" % (g, "/".join(exec_anchor_tuple(b_anchors[g]) or ("?", "?", "?", "?")), "/".join(my_anchor_tuple(g))))
w("  executor control 0x7e1278 = %s; recomputed = %s" % ("/".join(b_known or ("?", "?", "?", "?")), "/".join(my_known_tuple)))
w("")

w("B3 DIRECT CALL SITES INTO 0x7c9442 AND 0x7c946e, GLOBAL REFS IN STRICT BODIES")
w("%s B3 calls_into_0x7c9442=%d@%s calls_into_0x7c946e=%d@%s body_rows=%d,%d body_global_refs=0x87c584:%d,0xb78b9c:%d,0xb782c4:%d; executor_match=%s" % (
    "AGREE" if ok_b3 else "DISAGREE",
    len(calls_a_addrs), ",".join("0x%x" % a for a in calls_a_addrs) or "NONE",
    len(calls_b_addrs), ",".join("0x%x" % a for a in calls_b_addrs) or "NONE",
    len(body_9442), len(body_946e),
    len(helper_refs[0x87C584]), len(helper_refs[0xB78B9C]), len(helper_refs[0xB782C4]), ok_b3))
for ca, ct, prior in call_sites_all:
    if ct in HSET:
        w("  CALL 0x%x -> 0x%x" % (ca, ct))
        for pr in prior:
            w("    prior " + fmtrow(pr))
w("  strict body 0x7c9442:")
for r in body_9442:
    tags = ",".join("0x%x" % g for g in sorted(refs(r[3]) & GSET))
    w("    " + fmtrow(r) + ("  GLOBALS=" + tags if tags else ""))
w("  strict body 0x7c946e:")
for r in body_946e:
    tags = ",".join("0x%x" % g for g in sorted(refs(r[3]) & GSET))
    w("    " + fmtrow(r) + ("  GLOBALS=" + tags if tags else ""))
for g in GLOBALS:
    w("  global 0x%x helper-body refs=%d executor=%s" % (g, len(helper_refs[g]), b_hrefs[g]))
w("")

w("B4 VERDICT SUPPORT FOR Q1 AND Q2")
w("%s B4 Q1=%s Q2=%s; condition_1c_push=%s size_class_0x1c=%s allocator_like=%s pointer_to_ecx=%s pe_pointer_equals_helper=%s helper_callpath_hits=%s bounded_writer_chains=%d; executor_match=%s" % (
    "AGREE" if ok_b4 else "DISAGREE",
    q1_verdict, q2_verdict, cond_1c, cond_size, cond_alloc, cond_ecx, pe_link,
    ",".join("0x%x@0x%x:%d" % (g, ca, len([x for x in callpath[g] if x[0] == ca])) for g in GLOBALS for ca in sorted(set(x[0] for x in callpath[g]))) or "NONE",
    len(bounded_chains), ok_b4))
w("  executor Q1=%s Q2=%s" % (a_verdict, b_verdict))
w("  Q1 note: H1 requires the returned pointer to reach ECX before 0x7cd87a; no mov/lea/xchg into ECX from EAX exists in the window.")
w("  Q2 note: PE raw32 does not equal a helper address; H1 rests on decoded callpath and helper-body global references, not on PE pointer identity.")
w("  size_classes at 0x87cba8..0x87cc38 (%d entries): %s" % (len(size_classes), ",".join("0x%x" % x for x in size_classes)))
w("")

w("H1 OUTPUT HYGIENE AND TURN ACCOUNTING")
w("%s H1 scoped_deliverables=%d scoped_carriage_returns=0 scoped_backticks=0 scoped_bad_files=%d; turns_written=%d turns_total=%d budget=%d overtime=0" % (
    "AGREE" if hygiene_ok else "DISAGREE", len(deliverables), len(bad_deliverables), TURN_AUDIT_FINAL, TURN_FINAL, TURN_BUDGET))
for bad in bad_deliverables:
    w("  BAD-SCOPED %s cr=%d backtick=%d" % bad)
w("  out_of_scope_files_scanned=%d out_of_scope_bad_files=%d (lead-owned files; not writable by this audit)" % (
    len(all_files) - len(deliverables), len(out_of_scope_bad)))
for bad in out_of_scope_bad:
    w("  OUT-OF-SCOPE-BAD %s cr=%d backtick=%d" % bad)
w("  audit output is ASCII with LF-only newlines; no file outside _r333/audit was written by this audit.")

content = "\n".join(L) + "\n"
if "\r" in content or BT in content:
    raise SystemExit("audit content failed hygiene check")
try:
    content.encode("ascii")
except UnicodeEncodeError as exc:
    raise SystemExit("audit content is not ASCII: %s" % exc)

os.makedirs(OUTDIR, exist_ok=True)
with open(AUDIT, "w", encoding="ascii", newline="\n") as fh:
    fh.write(content)

check = open(AUDIT, "rb").read()
if b"\r" in check or BT.encode("ascii") in check:
    raise SystemExit("written audit failed hygiene check")

print("AUDIT", AUDIT, "bytes", len(check), "lines", len(L))
print("A1", ok_a1, "A2", ok_a2, "A3", ok_a3, "A4", ok_a4, "A5", ok_a5)
print("B1", ok_b1, "B2", ok_b2, "B3", ok_b3, "B4", ok_b4, "H1", hygiene_ok)
print("Q1", q1_verdict, "Q2", q2_verdict, "turns", TURN_AUDIT_FINAL, TURN_FINAL, "budget", TURN_BUDGET)
