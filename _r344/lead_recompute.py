#!/usr/bin/env python3
# R344 lead independent recompute: key byte anchors, global refs, direct edges,
# caller-body field writes and static pointer candidates. One TSV pass, one PE pass.
import collections, hashlib, os, struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r344/lead_recompute.txt"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IB = 0x400000
ENTRY = 0x7d02be
CALLEE = 0x7cf7e8
CALLERS = (0x7c9406, 0x7d0fd8, 0x7d101c)
GLOBALS = (0xb78b88, 0xb78b90, 0xb78b98)


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_write(m, operands):
    ml = (m or "").lower()
    if ml.split()[0] in ("cmp", "test", "push", "jmp", "je", "jne", "call", "ret", "nop", "lea"):
        return False
    left = (operands or "").split(",", 1)[0].strip().lower()
    # destination is memory when the left operand contains a bracketed address
    return "[" in left


rows = []
refs = collections.defaultdict(list)
target_refs = collections.defaultdict(list)
physical = 0
parse_fail = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        physical += 1
        parts = line.rstrip("\n").rstrip("\r").split("\t")
        if len(parts) < 4:
            parse_fail += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        hx, mnemonic, operands = parts[1], parts[2], parts[3]
        row = (addr, hx, mnemonic, operands)
        rows.append(row)
        for g in GLOBALS:
            if ("0x%x" % g) in operands.lower():
                refs[g].append(row)
        if ("0x%x" % ENTRY) in operands.lower() or ("0x%x" % CALLEE) in operands.lower():
            target_refs[addr].append(row)
        # rel32 direct edges to known targets
        if mnemonic in ("call", "jmp") and hx.startswith("e8") or (mnemonic == "jmp" and hx.startswith("e9")):
            pass
        if mnemonic in ("call", "jmp") and len(hx) >= 10 and hx[:2] in ("e8", "e9"):
            rel = struct.unpack("<i", bytes.fromhex(hx[2:10]))[0]
            target = addr + 5 + rel
            if target in (ENTRY, CALLEE):
                target_refs[target].append((addr, hx, mnemonic, operands, "computed"))

rows.sort(key=lambda r: r[0])
by_addr = {r[0]: r for r in rows}
idx = {r[0]: i for i, r in enumerate(rows)}


def boundaries(a):
    i = idx[a]
    p = a
    for j in range(i - 1, max(-1, i - 600), -1):
        if rows[j][2].lower().startswith("ret"):
            p = rows[j][0]
            break
    else:
        p = rows[max(0, i - 200)][0]
    n = a
    for j in range(i + 1, min(len(rows), i + 600)):
        if rows[j][2].lower().startswith("ret"):
            n = rows[j][0]
            break
    else:
        n = rows[min(len(rows) - 1, i + 200)][0]
    return p, n


def body(a):
    p, n = boundaries(a)
    i, j = idx[p], idx[n]
    return [r for r in rows[i:j + 1] if p <= r[0] <= n]


pe = open(PE, "rb").read()
needle = struct.pack("<I", ENTRY)
ptr_off = []
pos = 0
while True:
    k = pe.find(needle, pos)
    if k < 0:
        break
    ptr_off.append(k)
    pos = k + 1

line = []
def emit(s=""):
    line.append(s)

emit("R344_LEAD_RECOMPUTE")
emit("TSV_SHA256=%s MATCH=%s" % (sha(TSV), sha(TSV) == EXP_TSV))
emit("PE_SHA256=%s MATCH=%s" % (sha(PE), sha(PE) == EXP_PE))
emit("TSV_PHYSICAL=%d PARSE_FAIL=%d" % (physical, parse_fail))
emit("PE_SIZE=%d" % len(pe))
emit("---GLOBAL_REFS---")
for g in GLOBALS:
    gg = refs[g]
    writes = [r for r in gg if is_write(r[2], r[3])]
    emit("GLOBAL=0x%x refs=%d writes=%d" % (g, len(gg), len(writes)))
    for r in gg:
        emit("  %08x %s %s %s %s" % (r[0], r[1], r[2], r[3], "W" if is_write(r[2], r[3]) else "R"))
emit("---STATIC_ENTRY_POINTERS---")
emit("PE_DWORD_PTR_0x7d02be_COUNT=%d OFFSETS=%s" % (len(ptr_off), ",".join("0x%x" % o for o in ptr_off[:20])))
src_lea = [r for r in rows if ("%08x" % ENTRY) in r[1].lower() or ("0x%x" % ENTRY) in r[3].lower()]
emit("TSV_LEA_OR_OPERAND_0x7d02be_COUNT=%d" % len(src_lea))
for r in src_lea[:20]:
    emit("  %08x %s %s %s" % r)
emit("---CALL_DIRECT_EDGES---")
for target in (ENTRY, CALLEE):
    edges = [r for r in target_refs[target] if len(r) == 5]
    exact = [r for r in target_refs[target] if len(r) == 4]
    emit("TARGET=0x%x computed_edges=%d operand_mentions=%d" % (target, len(edges), len(exact)))
    for r in edges:
        emit("  CALLER %08x %s %s %s" % (r[0], r[1], r[2], r[3]))
emit("---REMOVAL_BODY---")
p, n = boundaries(ENTRY)
rem = body(ENTRY)
emit("RANGE=0x%x..0x%x COUNT=%d" % (p, n, len(rem)))
for r in rem:
    emit("  %08x %s %s %s" % r)
emit("---CALLER_BODIES_FIELDS---")
field_disp = ("+0x0", "+0x4", "+0x8", "+0xc", "+0x10")
for ca in CALLERS:
    cp, cn = boundaries(ca)
    cb = body(ca)
    emit("CALLER=0x%x BODY=0x%x..0x%x COUNT=%d" % (ca, cp, cn, len(cb)))
    callrows = [r for r in cb if r[0] == ca]
    for r in callrows:
        emit("  CALLROW %08x %s %s %s" % r)
    grefs = [r for r in cb if any(("0x%x" % g) in r[3].lower() for g in GLOBALS)]
    emit("  GLOBAL_REFS=%d" % len(grefs))
    for r in grefs:
        emit("    %08x %s %s %s %s" % (r[0], r[1], r[2], r[3], "W" if is_write(r[2], r[3]) else "R"))
    fw = [r for r in cb if is_write(r[2], r[3]) and any(d in r[3].lower() for d in field_disp) and "ptr [" in r[3].lower()]
    emit("  FIELD_WRITES=%d" % len(fw))
    for r in fw:
        emit("    %08x %s %s %s" % r)
emit("---PE_ANCHORS---")
for va in (0x7d02be, 0x7d02c5, 0x7c9406, 0x7d0fd8, 0x7d101c):
    off = va - IB
    win = pe[off:off + 16].hex()
    row = by_addr.get(va)
    ok = bool(row and row[1].lower().startswith(win[:len(row[1])]))
    emit("VA=0x%x OFF=0x%x PE16=%s TSV=%s MATCH=%s" % (va, off, win, row[1] if row else "MISSING", ok))
emit("---CONTROLS---")
for fake in (0x7d02bf, 0x7d02c6, 0x7c9407, 0x7d0fd9, 0x7d101d):
    c = 1 if fake in by_addr else 0
    pcount = pe.count(struct.pack("<I", fake))
    emit("FAKE=0x%x TSV=%d PE_DWORD=%d" % (fake, c, pcount))
ok_tsv = sha(TSV) == EXP_TSV and physical == 1392706 and parse_fail == 0
ok_pe = sha(PE) == EXP_PE
callers_edges = [r[0] for r in target_refs[CALLEE] if len(r) == 5]
ok_calls = sorted(callers_edges) == sorted(CALLERS)
ok_ptr = len(ptr_off) == 0 and len(src_lea) == 0
ok_anchor = all((by_addr.get(v) and by_addr[v][1].lower().startswith(pe[v - IB:v - IB + 16].hex()[:len(by_addr[v][1])])) for v in (0x7d02be, 0x7d02c5, 0x7c9406, 0x7d0fd8, 0x7d101c))
ok_fake = all(((f not in by_addr) and pe.count(struct.pack("<I", f)) == 0) for f in (0x7d02bf, 0x7d02c6, 0x7c9407, 0x7d0fd9, 0x7d101d))
emit("LEAD_ASSERTIONS tsv=%s pe=%s three_callers=%s no_static_ptr=%s anchors=%s fakes=%s" % (ok_tsv, ok_pe, ok_calls, ok_ptr, ok_anchor, ok_fake))
emit("ALL_LEAD_ASSERTIONS_PASS=%s" % (ok_tsv and ok_pe and ok_calls and ok_ptr and ok_anchor and ok_fake))
os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(line) + "\n")
print("WROTE", OUT)
print("ALL_LEAD_ASSERTIONS_PASS=%s" % (ok_tsv and ok_pe and ok_calls and ok_ptr and ok_anchor and ok_fake))
print("GLOBAL_REF_COUNTS", {("0x%x" % g): (len(refs[g]), len([r for r in refs[g] if is_write(r[2], r[3])])) for g in GLOBALS})
print("CALLERS", sorted(callers_edges), "PTR", len(ptr_off), "LEA", len(src_lea))
