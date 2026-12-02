import os, sys, re, bisect, hashlib, io, contextlib

BASE = "/home/t628/projects/ra2-campaign-forge"
os.chdir(BASE)
sys.path.insert(0, "_r287b")
from lib import rd, dis, show, sec_of

TSV = "_r281_lead/insn.tsv"
BIN = "ra2bench/gamemd.exe"
OUT = "_r292/a_probe.txt"

rows = []
with open(TSV, encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        a = int(p[0], 16)
        raw = p[1] if len(p) > 1 else ""
        mn = p[2] if len(p) > 2 else ""
        op = p[3] if len(p) > 3 else ""
        rows.append((a, raw, mn, op))
ADDR = [r[0] for r in rows]
INS = {a: (raw, mn, op) for a, raw, mn, op in rows}

HEXOP = re.compile(r"^0x([0-9a-fA-F]+)$")
CALLT = sorted({int(HEXOP.match(op).group(1), 16)
                for a, raw, mn, op in rows
                if mn == "call" and HEXOP.match(op)})


def fent(a):
    i = bisect.bisect_right(CALLT, a) - 1
    return CALLT[i] if i >= 0 else None


def fnext(a):
    i = bisect.bisect_right(CALLT, a)
    return CALLT[i] if i < len(CALLT) else None


def body_span(entry):
    nxt = fnext(entry)
    hi_va = (nxt - 1) if nxt else ADDR[-1]
    lo = bisect.bisect_left(ADDR, entry)
    hi = bisect.bisect_right(ADDR, hi_va) - 1
    return lo, hi, hi_va


def iline(a):
    raw, mn, op = INS[a]
    return "%08x  %-22s %-8s %s" % (a, raw, mn, op)


def show_cap(va, size, label):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        show(va, size, label)
    out = buf.getvalue().rstrip("\n")
    # 同时输出 insn.tsv 形态的紧凑行，便于报告三件套抽取（地址 TAB 字节 TAB 助记符 TAB 操作数）
    for a, sz, mn, op in dis(va, size):
        out += "\n%s\t%s\t%s\t%s" % ("%08x" % a, "".join("%02x" % b for b in rd(a, sz)), mn, op)
    return out


def cstr(va, n=240):
    b = rd(va, n)
    if not b:
        return "<unmapped>"
    return b.split(b"\x00")[0].decode("latin-1", "replace").replace("\n", "\\n").replace("\r", "\\r")


FIELD_RE = re.compile(r"(?i)\b(byte|word|dword) ptr \[([^\]]*?)\+\s*0x1ec\]")
EXACT_RE = re.compile(r"(?i)\+\s*0x1ec\]")


def field_refs(lo, hi):
    found = []
    for idx in range(lo, hi + 1):
        a = ADDR[idx]
        raw, mn, op = INS[a]
        parts = op.split(",", 1)
        for pi, part in enumerate(parts):
            m = FIELD_RE.search(part)
            if not m or not EXACT_RE.search(part):
                continue
            pure_store = (mn == "mov" and pi == 0 and len(parts) == 2)
            found.append((a, raw, mn, op, m.group(1).lower(), m.group(2).strip(), pure_store))
    return found


def write_refs_all():
    out = []
    for a, raw, mn, op in rows:
        if "[esp" in op:
            continue
        parts = op.split(",", 1)
        if len(parts) != 2 or mn != "mov":
            continue
        m = FIELD_RE.search(parts[0])
        if m and EXACT_RE.search(parts[0]):
            out.append((a, raw, mn, op, m.group(1).lower(), m.group(2).strip(), fent(a)))
    return out


L = []


def P(s=""):
    L.append(str(s))


sha_bin = hashlib.sha256(open(BIN, "rb").read()).hexdigest()
sha_tsv = hashlib.sha256(open(TSV, "rb").read()).hexdigest()

P("R292-A evidence probe: HouseClass +0x1EC")
P("BASE=" + BASE)
P("BIN=" + BIN + " bytes=%d sha256=%s" % (os.path.getsize(BIN), sha_bin))
P("TSV=" + TSV + " lines=%d sha256=%s" % (len(rows), sha_tsv))
P("CALLT distinct=%d" % len(CALLT))
P()

TARGETS = [(0x68AD0C, "0x689e90 expectation"), (0x64C9F4, "0x64c380 expectation")]
FUNCS = {}
for target, label in TARGETS:
    entry = fent(target)
    lo, hi, hi_va = body_span(entry)
    rets = [ADDR[i] for i in range(lo, hi + 1) if INS[ADDR[i]][1] == "ret"]
    callers = [a for a, raw, mn, op in rows if mn == "call" and op.lower() == ("0x%x" % entry)]
    refs = field_refs(lo, hi)
    strings = []
    for i in range(lo, hi + 1):
        a = ADDR[i]
        raw, mn, op = INS[a]
        m = HEXOP.match(op)
        if mn == "push" and m:
            v = int(m.group(1), 16)
            if 0x800000 <= v <= 0x8FFFFF:
                strings.append((a, raw, op, v, cstr(v)))
    FUNCS[entry] = (target, label, lo, hi, hi_va, rets, callers, refs, strings)

    P("=== FUNCTION %08x (target %08x, %s) ===" % (entry, target, label))
    P("fent(%08x)=%08x ; next call target=%s ; body=%08x..%08x ; section=%s" %
      (target, entry, ("%08x" % fnext(entry)) if fnext(entry) else "none", entry, hi_va, sec_of(entry)))
    P("all rets (%d): %s" % (len(rets), " ".join("%08x" % a for a in rets)))
    P("direct callers (%d): %s" % (len(callers), " ".join("%08x" % a for a in callers)))
    for ca in callers:
        ci = bisect.bisect_left(ADDR, ca)
        P(" caller context %08x:" % ca)
        for k in range(max(0, ci - 3), min(len(rows), ci + 4)):
            P("   " + iline(ADDR[k]))
    P("push 0x8xxxxx literals (%d):" % len(strings))
    for a, raw, op, v, txt in strings:
        P(" %08x  %-22s %-8s %s  -> %s" % (a, raw, "push", op, txt))
    P("+0x1EC refs in body (%d):" % len(refs))
    for a, raw, mn, op, width, base, pure_store in refs:
        P(" %08x  %-22s %-8s %-52s width=%s base=%s pure_store=%s" %
          (a, raw, mn, op, width, base, pure_store))
        ai = bisect.bisect_left(ADDR, a)
        for k in range(max(lo, ai - 5), min(hi, ai + 7) + 1):
            P("   " + (">" if ADDR[k] == a else " ") + " " + iline(ADDR[k]))
        P("   ---")
    if rets:
        first = rets[0]
        size = (first + len(INS[first][0]) // 2) - entry
        P("lib.show entry..first ret (%08x, size=%#x):" % (entry, size))
        P(show_cap(entry, size, "FUNC_%08x_ENTRY_TO_FIRST_RET" % entry))
    P()

P("=== PREDICATE 0x50b730 ===")
P(show_cap(0x50B730, 0x30, "PRED_50B730"))
P("direct callers of 0x50b730=%d" % sum(1 for a, raw, mn, op in rows
                                       if mn == "call" and op == "0x50b730"))
P()

writes = write_refs_all()
WBY = sorted([w for w in writes if w[4] == "byte"], key=lambda x: x[0])
WDW = sorted([w for w in writes if w[4] == "dword"], key=lambda x: x[0])
P("=== FULL-CORPUS +0x1EC OBJECT WRITES (align to R291) ===")
P("byte writes=%d : %s" % (len(WBY), " ".join("%08x" % w[0] for w in WBY)))
for w in WBY:
    P(" %08x %-22s %-8s %-50s fn=%s" % (w[0], w[1], w[2], w[3], ("%08x" % w[6]) if w[6] else "?"))
P("dword writes=%d : %s" % (len(WDW), " ".join("%08x" % w[0] for w in WDW)))
for w in WDW:
    P(" %08x %-22s %-8s %-50s fn=%s" % (w[0], w[1], w[2], w[3], ("%08x" % w[6]) if w[6] else "?"))
P()

reads = []
for a, raw, mn, op in rows:
    if "[esp" in op:
        continue
    parts = op.split(",", 1)
    for pi, part in enumerate(parts):
        m = FIELD_RE.search(part)
        if not m or not EXACT_RE.search(part):
            continue
        if mn == "mov" and pi == 0 and len(parts) == 2:
            continue
        reads.append((a, raw, mn, op, m.group(1).lower(), m.group(2).strip(), fent(a)))
reads.sort(key=lambda x: x[0])
RBY = [r for r in reads if r[4] == "byte"]
RDW = [r for r in reads if r[4] == "dword"]
RWD = [r for r in reads if r[4] == "word"]
P("=== FULL-CORPUS +0x1EC OBJECT READS ===")
P("byte reads=%d : %s" % (len(RBY), " ".join("%08x" % r[0] for r in RBY)))
for r in RBY:
    P(" %08x %-22s %-8s %-56s fn=%s" % (r[0], r[1], r[2], r[3], ("%08x" % r[6]) if r[6] else "?"))
P("dword reads=%d : %s" % (len(RDW), " ".join("%08x" % r[0] for r in RDW)))
for r in RDW:
    P(" %08x %-22s %-8s %-56s fn=%s" % (r[0], r[1], r[2], r[3], ("%08x" % r[6]) if r[6] else "?"))
P("word reads=%d : %s" % (len(RWD), " ".join("%08x" % r[0] for r in RWD)))
P("stack-excluded rows=%d" % sum(1 for a, raw, mn, op in rows
                                 if "[esp" in op and FIELD_RE.search(op)))
P()

exp_wby = {0x4F56E5, 0x50A5F4, 0x64C9F4, 0x6880AD, 0x6881B1, 0x68AD0C}
exp_wdw = {0x5F7134, 0x5F8BEA, 0x5F92B5, 0x6112EC, 0x665916, 0x669805, 0x6F2CD5}
assert set(w[0] for w in WBY) == exp_wby, "R291 byte-write alignment failed"
assert set(w[0] for w in WDW) == exp_wdw, "R291 dword-write alignment failed"
assert not any("0x1ee]" in op and FIELD_RE.search(op) for a, raw, mn, op in rows), "0x1ee control failed"
assert not any(EXACT_RE.search(op) and ("0x1ee]" in op or "0x1EE]" in op)
               for a, raw, mn, op, width, base, store in reads), "read 0x1ee control failed"
assert all(EXACT_RE.search(op) for a, raw, mn, op, width, base, store in reads), "exact-offset control failed"
assert fent(0x68AD0C) == 0x689E90, "fent control for 0x68ad0c failed"
assert fent(0x64C9F4) == 0x64C380, "fent control for 0x64c9f4 failed"
P("ASSERTIONS: all PASS (write alignment, 0x1ee non-capture, exact offset, fent targets)")
P()

with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")

print("WROTE %s lines=%d bytes=%d" % (OUT, len(L), os.path.getsize(OUT)))
print("sha_bin=%s" % sha_bin)
print("tsv_lines=%d tsv_sha=%s" % (len(rows), sha_tsv))
print("fent(0x68ad0c)=%08x fent(0x64c9f4)=%08x" % (fent(0x68AD0C), fent(0x64C9F4)))
print("byte_reads=%d dword_reads=%d byte_writes=%d dword_writes=%d" %
      (len(RBY), len(RDW), len(WBY), len(WDW)))
for entry in FUNCS:
    target, label, lo, hi, hi_va, rets, callers, refs, strings = FUNCS[entry]
    print("fn=%08x target=%08x rets=%d callers=%d strings=%d refs=%d firstret=%08x" %
          (entry, target, len(rets), len(callers), len(strings), len(refs), rets[0] if rets else 0))
print("assertions=PASS")
