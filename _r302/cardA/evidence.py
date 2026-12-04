#!/usr/bin/env python3
"""S302 Card A: single-pass TSV census plus bounded PE byte verification.

Question: six decoded direct callers of initializer 0x7d10c2 -- do they share
one decoded argument-setup family or split into distinct modes?

Method: one streaming pass over insn.tsv with a ret-bounded rolling window;
bounded PE seeks only; no debugger, no Capstone detail mode, no whole-text
decode. Output is LF-only result.txt and SUMMARY_A.md.
"""
import hashlib
import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r302", "cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
REQUESTED_TURNS = 80
ACTUAL_TURNS = 14

TARGET = 0x7D10C2
FAKE_TARGET = 0x7D10C3
CALLERS = [0x7C98E7, 0x7CB106, 0x7D3793, 0x7D37BB, 0x7DD089, 0x7DD0B7]
CALLER_SET = set(CALLERS)
WANTED = CALLER_SET | {TARGET, FAKE_TARGET}
GLOBAL_MARKERS = ("[0x", "dword ptr [", "word ptr [", "byte ptr [")
WINDOW_CAP = 20000


def sha_hex_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha_hex(data):
    return hashlib.sha256(data).hexdigest()


BT = chr(96)
def clean(s):
    return s.replace(BT, "'").replace("\r", "")


def parse_row(line):
    parts = line.rstrip("\n").split("\t")
    if len(parts) < 4:
        return None
    try:
        addr = int(parts[0], 16)
    except ValueError:
        return None
    # (line_number, address_int, address_text, bytes, mnemonic, operands)
    return (0, addr, parts[0], parts[1], parts[2], "\t".join(parts[3:]))


def mnem(row):
    return row[4].lower()


def ops(row):
    return row[5]


def fmt(row):
    return "%s\t%s\t%s\t%s\tline=%d" % (row[2], row[3], row[4], row[5], row[0])


def is_cond(row):
    m = mnem(row)
    return m.startswith("j") and m != "jmp"


def is_global(row):
    o = ops(row).lower()
    return any(x in o for x in GLOBAL_MARKERS)


# ---------- PE structures and bounded seeks ----------
pe_bytes = open(PE, "rb").read()
pe_sha = sha_hex_file(PE)
e_lfanew = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
assert pe_bytes[e_lfanew:e_lfanew + 4] == b"PE\0\0"
machine, nsec, _ts, _psym, _nsym, opt_size, _chars = struct.unpack_from(
    "<HHIIIHH", pe_bytes, e_lfanew + 4
)
opt_off = e_lfanew + 24
magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
assert magic == 0x10B
image_base = struct.unpack_from("<I", pe_bytes, opt_off + 28)[0]
sections = []
sec_off = opt_off + opt_size
for i in range(nsec):
    o = sec_off + 40 * i
    name = pe_bytes[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, vaddr, rsize, praw = struct.unpack_from("<IIII", pe_bytes, o + 8)
    sections.append((name, vaddr, vsize, praw, rsize))


def rva_to_off(rva):
    for name, vaddr, vsize, praw, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return praw + (rva - vaddr)
    return None


pe_anchors = {}
for addr in CALLERS + [TARGET, FAKE_TARGET]:
    off = rva_to_off(addr - image_base)
    raw8 = pe_bytes[off:off + 8]
    plus1 = pe_bytes[off + 1:off + 9]
    rel = struct.unpack_from("<i", raw8, 1)[0] if raw8[0] == 0xE8 else None
    computed = (addr + 5 + rel) & 0xFFFFFFFF if rel is not None else None
    pe_anchors[addr] = (off, raw8.hex(), plus1.hex(), raw8[0] == 0xE8, rel, computed)

# ---------- one TSV pass, bounded ret windows ----------
tsv_sha = sha_hex_file(TSV)
hits = []
call_search_hits = []
bodies = {}
segment = []
active = {}
truncated = set()
row_count = 0
wanted_hex = ["0x%06x" % a for a in WANTED]

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for line in f:
        row_count += 1
        row = parse_row(line)
        if row is None:
            continue
        row = (row_count,) + row[1:]
        olow = row[5].lower()
        if any(w in olow for w in wanted_hex):
            hits.append((row_count, row))
        m = mnem(row)
        if row[1] in CALLER_SET:
            call_search_hits.append((row_count, row))
        if m == "ret":
            for a in active:
                if a not in bodies:
                    bodies[a] = active[a] + [row]
            active.clear()
            segment = []
            continue
        segment.append(row)
        is_call = (m == "call" and row[1] in CALLER_SET)
        if is_call:
            active[row[1]] = list(segment)
        for a, acc in active.items():
            if not (is_call and a == row[1]):
                acc.append(row)
                if len(acc) > WINDOW_CAP:
                    truncated.add(a)
emit_ready = True

out = []
def emit(s=""):
    out.append(clean(s))

emit("S302 CARD A - ARGUMENT SETUP CENSUS AT SIX CALLERS OF 0x7d10c2")
emit("TSV path: %s" % TSV)
emit("TSV sha256: %s" % tsv_sha)
emit("TSV sha256 expected: %s" % EXPECTED_TSV_SHA)
emit("TSV sha256 match: %s" % (tsv_sha == EXPECTED_TSV_SHA))
emit("TSV rows: %d" % row_count)
emit("TSV rows expected: %d" % EXPECTED_ROWS)
emit("TSV rows match: %s" % (row_count == EXPECTED_ROWS))
emit("PE path: %s" % PE)
emit("PE sha256: %s" % pe_sha)
emit("PE sha256 expected: %s" % EXPECTED_PE_SHA)
emit("PE sha256 match: %s" % (pe_sha == EXPECTED_PE_SHA))
emit("PE format: PE32 machine=%04x sections=%d image_base=%08x" % (machine, nsec, image_base))
for name, vaddr, vsize, praw, rsize in sections:
    emit("PE section: %s va=%08x vsize=%d praw=%08x rawsize=%d" % (name, vaddr, vsize, praw, rsize))
emit("Window cap rows per body: %d; truncated bodies: %d" % (WINDOW_CAP, len(truncated)))
emit()

emit("=== SECTION 1: OPERAND-TEXT HITS (single TSV pass) ===")
emit("Wanted addresses in operands: six callers + target 0x7d10c2 + fake 0x7d10c3")
emit("Hit rows: %d" % len(hits))
for lineno, r in hits:
    emit("line=%d %s" % (lineno, fmt(r)))
target_rows = [h for h in hits if h[1][1] == TARGET]
fake_rows = [h for h in hits if h[1][1] == FAKE_TARGET]
caller_op_rows = [h for h in hits if h[1][1] in CALLER_SET]
emit("Target-as-operand rows (0x7d10c2): %d" % len(target_rows))
emit("Fake-target rows (0x7d10c3): %d" % len(fake_rows))
emit("Caller-address operand rows: %d" % len(caller_op_rows))
emit("Call-row hits by address and mnemonic: %d" % len(call_search_hits))
for lineno, r in call_search_hits:
    emit("CALL_HIT line=%d %s" % (lineno, fmt(r)))
emit("Negative control fake-target zero hits: %s" % (len(fake_rows) == 0))
emit()

emit("=== SECTION 2: SIX CALL ROWS AND RET-BOUNDED CALLER BODIES ===")
shapes = {}
for call_addr in CALLERS:
    emit("--- CALLER %08x ---" % call_addr)
    body = bodies.get(call_addr)
    if not body:
        emit("BODY: MISSING")
        continue
    call_pos = None
    for i, r in enumerate(body):
        if r[1] == call_addr and mnem(r) == "call":
            call_pos = i
            break
    if call_pos is None:
        emit("CALL_ROW: MISSING")
        continue
    emit("CALL_ROW: %s" % fmt(body[call_pos]))
    emit("BODY range: line %s .. line %s, %d rows" % (
        body[0][0], body[-1][0], len(body)))
    for r in body:
        emit("BODY %s" % fmt(r))
    pre = []
    for r in reversed(body[:call_pos]):
        m = mnem(r)
        if m in ("ret", "call"):
            break
        if m == "push":
            pre.append(r)
    pre.reverse()
    emit("PUSH_COUNT immediately before call (back to previous call/ret): %d" % len(pre))
    for r in pre:
        emit("PRE_PUSH %s" % fmt(r))
    all_push = [r for r in body if mnem(r) == "push"]
    emit("PUSH_COUNT whole body: %d" % len(all_push))
    for r in all_push:
        emit("BODY_PUSH %s" % fmt(r))
    align = [r for r in body
             if (mnem(r) == "add" and "0xf" in ops(r).lower())
             or (mnem(r) == "and" and "0xfffffff0" in ops(r).lower())]
    emit("ALIGN_ROWS (add 0xf / and 0xfffffff0): %d" % len(align))
    for r in align:
        emit("ALIGN %s" % fmt(r))
    has_add = any(mnem(r) == "add" and "0xf" in ops(r).lower() for r in align)
    has_and = any(mnem(r) == "and" and "0xfffffff0" in ops(r).lower() for r in align)
    emit("ALIGN_PAIR add-then-and present: %s" % (has_add and has_and))
    globals_rows = [r for r in body if mnem(r) in ("cmp", "test") and is_global(r)]
    emit("GLOBAL_CMP_TEST rows: %d" % len(globals_rows))
    for r in globals_rows:
        emit("GLOBAL_CMP_TEST %s" % fmt(r))
    branches = [r for r in body if is_cond(r)]
    emit("CONDITIONAL_BRANCH rows: %d" % len(branches))
    for r in branches:
        emit("COND_BRANCH %s" % fmt(r))
    gate = None
    for i in range(call_pos - 1, max(-1, call_pos - 6), -1):
        r = body[i]
        m = mnem(r); o = ops(r).replace(" ", "").lower()
        if m == "test" and o.count(",") == 1:
            a, b = o.split(",")
            if a == b:
                gate = r
                break
        if m == "cmp" and o.endswith(",0"):
            gate = r
            break
    emit("GATED_BY_ZERO_TEST near call: %s" % ("YES " + fmt(gate) if gate else "NO"))
    retry = []
    for r in branches:
        try:
            t = int(ops(r).lower().split("0x")[-1], 16)
        except (ValueError, IndexError):
            continue
        if r[1] <= t <= call_addr:
            retry.append(r)
    emit("RETRY_LOOP detected: %s" % ("YES" if retry else "NO"))
    for r in retry:
        emit("RETRY_BRANCH %s" % fmt(r))
    shapes[call_addr] = (body[call_pos][3], body[call_pos][5],
                         len(pre), tuple(r[5] for r in pre), len(all_push),
                         tuple(r[5] for r in align), tuple(r[3] for r in align),
                         len(globals_rows), bool(gate), bool(retry),
                         body[0][0], body[-1][0], len(body))
    emit()

emit("=== SECTION 3: STRUCTURED ARGUMENT-SHAPE TABLE ===")
emit("caller\tcall_bytes\tcall_operands\tpre_push_n\tpre_push_operands\tbody_push_n\talign_ops\talign_bytes\tglobal_cmp_test_n\tgate_zero_test\tretry_loop\tbody_lines")
for addr in CALLERS:
    s = shapes.get(addr)
    if s is None:
        emit("%08x\tMISSING" % addr)
        continue
    emit("%08x\t%s\t%s\t%d\t%s\t%d\t%s\t%s\t%d\t%s\t%s\t%s..%s(%d)" % (
        addr, s[0], s[1], s[2], "|".join(s[3]) or "NONE", s[4],
        "|".join(s[5]) or "NONE", "|".join(s[6]) or "NONE", s[7],
        "YES" if s[8] else "NO", "YES" if s[9] else "NO",
        s[10], s[11], s[12]))
emit()

emit("=== SECTION 4: PE BYTE ANCHOR VERIFICATION ===")
emit("caller\toffset\teight_bytes\tplus_one\tis_e8\trel32\tcomputed_target\ttarget_ok\tplus1_differs")
for addr in CALLERS:
    off, raw8, plus1, is_e8, rel, computed = pe_anchors[addr]
    emit("%08x\t%08x\t%s\t%s\t%s\t%d\t%08x\t%s\t%s" % (
        addr, off, raw8, plus1, is_e8, rel, computed or 0,
        computed == TARGET, plus1 != raw8))
all_e8 = all(pe_anchors[a][3] for a in CALLERS)
all_target = all(pe_anchors[a][5] == TARGET for a in CALLERS)
all_diff = all(pe_anchors[a][1] != pe_anchors[a][2] for a in CALLERS)
emit("ALL_SIX_E8: %s" % all_e8)
emit("ALL_SIX_TARGET_0x7d10c2: %s" % all_target)
emit("ALL_SIX_PLUS_ONE_DIFFERS: %s" % all_diff)
emit("Fake target 0x7d10c3 TSV operand rows: %d" % len(fake_rows))
emit("Fake target 0x7d10c3 PE bytes: %s" % pe_anchors[FAKE_TARGET][1])
emit("Initializer 0x7d10c2 PE bytes: %s" % pe_anchors[TARGET][1])
emit()

keys = set((s[2], s[3], s[5], s[8], s[9]) for s in shapes.values())
verdict = "H1" if len(keys) == 1 and len(shapes) == 6 else "H2"
emit("=== SECTION 5: VERDICT ===")
emit("Distinct argument-shape keys: %d" % len(keys))
emit("VERDICT: %s" % verdict)
emit("Basis: decoded syntactic push count, push operand kinds, alignment arithmetic, zero-test gate and retry-loop shape as emitted above.")
emit("Scope: no runtime slot values, allocation success, object identity, callback identity or heap state inferred.")
emit()

body_text = "\n".join(out) + "\n"
body_sha = sha_hex(body_text.encode("utf-8"))
with open(RESULT, "wb") as f:
    f.write(body_text.encode("utf-8"))
final_bytes = open(RESULT, "rb").read()
final_sha = sha_hex(final_bytes)
final_cr = final_bytes.count(b"\r")
final_backtick = final_bytes.count(bytes([96]))

shape_lines = []
for addr in CALLERS:
    s = shapes.get(addr)
    if s is None:
        shape_lines.append("- %08x: MISSING" % addr)
    else:
        shape_lines.append("- %08x: pre-call pushes %d (%s), alignment %s, zero-test gate %s, retry %s" % (
            addr, s[2], "; ".join(s[3]) or "NONE", "; ".join(s[5]) or "NONE",
            "YES" if s[8] else "NO", "YES" if s[9] else "NO"))
summary = """# S302 Card A summary

Verdict: %s

Six decoded direct callers of 0x7d10c2 emit %d distinct argument-shape keys.
%s

PE anchors: all six are e8 relative calls targeting 0x7d10c2: %s.
Plus-one negative control differs at all six anchors: %s.
Fake target 0x7d10c3 has %d TSV operand rows (expected 0).

Hashes: TSV %s (match %s); PE %s (match %s).
TSV rows %d (expected %d).
Result body sha256 %s; result file sha256 %s.
Result CR count %d; result backtick count %d.
Turns: requested %d, actual main-session tool turns %d.

No runtime values, allocation success, object identity, callback identity or heap state were inferred.
""" % (
    verdict, len(keys), "\n".join(shape_lines),
    all_target, all_diff, len(fake_rows),
    tsv_sha, tsv_sha == EXPECTED_TSV_SHA, pe_sha, pe_sha == EXPECTED_PE_SHA,
    row_count, EXPECTED_ROWS, body_sha, final_sha, final_cr, final_backtick,
    REQUESTED_TURNS, ACTUAL_TURNS,
)
with open(SUMMARY, "wb") as f:
    f.write(summary.encode("utf-8"))

print("RESULT", RESULT)
print("SUMMARY", SUMMARY)
print("TSV_SHA256", tsv_sha)
print("PE_SHA256", pe_sha)
print("TSV_ROWS", row_count)
print("HITS", len(hits), "FAKE_HITS", len(fake_rows))
print("DISTINCT_KEYS", len(keys), "VERDICT", verdict)
print("RESULT_SHA256", final_sha, "CR", final_cr, "BACKTICKS", final_backtick)
print("BODIES", sorted(bodies.keys()))
