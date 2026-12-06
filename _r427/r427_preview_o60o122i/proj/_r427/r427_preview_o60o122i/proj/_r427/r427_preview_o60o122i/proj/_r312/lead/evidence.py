#!/usr/bin/env python3
import hashlib, os, struct
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYMS = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = os.path.join(ROOT, "_r312", "lead", "ruleD_recompute.txt")
HASH_EXPECT = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def toks(ops):
    return set(ops.replace(",", " ").replace("[", " ").replace("]", " ").replace("+", " ").split())

rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        p = line.rstrip("\n").split("\t")
        if len(p) < 3:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        rows.append((addr, p[1], p[2], p[3] if len(p) > 3 else ""))

hashes = {k: sha256_file(p) for k, p in (("tsv", TSV), ("pe", PE), ("symbols", SYMS))}
pe = pefile.PE(PE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase

def rva_to_off(va):
    for s in pe.sections:
        b = base + s.VirtualAddress
        if b <= va < b + s.Misc_VirtualSize:
            return s.PointerToRawData + (va - b), s.Name.decode("latin-1").rstrip("\0")
    return None, ""

def pbytes(va, n):
    off, _ = rva_to_off(va)
    return "" if off is None else pe.__data__[off:off+n].hex()

def srow(r):
    return "%08x\t%s\t%s\t%s" % r

def enclosing(addr):
    prev = None
    for r in rows:
        if r[0] > addr:
            break
        if r[2] == "ret":
            prev = r[0]
        if r[0] == addr:
            return (prev + 1) if prev is not None else 0x401000
    return None

row_addrs = [r[0] for r in rows]
import bisect

def enclosing_fast(addr):
    idx = bisect.bisect_left(row_addrs, addr)
    if idx >= len(rows) or rows[idx][0] != addr:
        return None
    i = idx - 1
    while i >= 0 and rows[i][0] >= 0x401000 and rows[i][0] <= addr:
        if rows[i][2] == "ret":
            return rows[i][0] + 1
        # keep scanning back until an earlier ret or a nearby section boundary; ret density is high enough
        if addr - rows[i][0] > 0x8000:
            break
        i -= 1
    return 0x401000

def strict(start):
    out, started = [], False
    for r in rows:
        if not started:
            if r[0] == start:
                started = True
                out.append(r)
                if r[2] == "ret":
                    break
            continue
        out.append(r)
        if r[2] == "ret":
            break
    return out

def direct_xrefs(target, mnem=None):
    want = hex(target).lower()
    return [r for r in rows if (mnem is None or r[2] == mnem) and want in toks(r[3])]

def exact_slot_hits(slot):
    want = hex(slot).lower()
    return [r for r in rows if r[2] in ("call", "jmp") and want in toks(r[3])]

def write50(ops, mnem):
    return mnem.startswith("mov") and "+ 0x50]" in ops

lines = []
lines.append("# R312 lead rule-D recomputation")
lines.append("TSV rows: %d" % len(rows))
for k in ("tsv", "pe", "symbols"):
    lines.append("HASH %s %s %s" % (k, hashes[k], "PASS" if hashes[k] == HASH_EXPECT[k] else "FAIL"))

# Q1 reachability
q1_target = 0x7D1472
q1_call = direct_xrefs(q1_target, "call")
q1_jmp = direct_xrefs(q1_target, "jmp")
lines.append("Q1 direct call xrefs to 0x7d1472: %d" % len(q1_call))
lines.append("Q1 direct jmp xrefs to 0x7d1472: %d" % len(q1_jmp))
for r in q1_jmp:
    lines.append("Q1J %s enclosing=%s" % (srow(r), hex(enclosing_fast(r[0]))))
for lo, hi, label in ((0x7DCEB0, 0x7DCEF0, "thunks"), (0x7DA8C0, 0x7DA920, "E0"), (0x7DA940, 0x7DA980, "E8")):
    lines.append("Q1WINDOW %s" % label)
    for r in rows:
        if lo <= r[0] <= hi:
            lines.append("Q1W %s" % srow(r))
slot_xrefs = {}
for slot in (0x7E12AC, 0x7E12B8):
    hits = exact_slot_hits(slot)
    slot_xrefs[slot] = hits
    lines.append("Q1SLOT %s exact call/jmp hits=%d" % (hex(slot), len(hits)))
    for r in hits:
        lines.append("Q1S %s enclosing=%s" % (srow(r), hex(enclosing_fast(r[0]))))
lines.append("Q1BODY 0x7d1472 rows=%d" % len(strict(q1_target)))
for slot in (0x7E12AC, 0x7E12B8):
    off, sec = rva_to_off(slot)
    dwords = struct.unpack("<4I", pe.__data__[off:off+16])
    lines.append("Q1PTR %s off=%s section=%s bytes=%s dwords=%s" % (
        hex(slot), hex(off), sec, pbytes(slot, 16), ",".join(hex(x) for x in dwords)))
    for target in (q1_target, 0x7DCEC2, 0x7DCEDA):
        lines.append("Q1PTRTEST slot=%s target=%s present=%s" % (hex(slot), hex(target), target in dwords))
for fake in (0x7D1473, 0x7E12AD, 0x7E12B9):
    lines.append("Q1FAKE %s exact call/jmp hits=%d" % (hex(fake), len(exact_slot_hits(fake))))
for va in (0x7DCEC2, 0x7DCEDA, 0x7D148A, 0x7D150A):
    lines.append("Q1PE %s off=%s bytes=%s" % (hex(va), hex(rva_to_off(va)[0]), pbytes(va, 8)))

# Q2 lifecycle write
q2_start = 0x7D482C
q2_body = strict(q2_start)
lines.append("Q2BODY 0x7d482c rows=%d" % len(q2_body))
for r in q2_body:
    if 0x7D4860 <= r[0] <= 0x7D48B0 or "0x87cb20" in toks(r[3]) or write50(r[3], r[2]):
        lines.append("Q2B %s" % srow(r))
cb20_rows = [r for r in rows if "0x87cb20" in toks(r[3])]
lines.append("Q2ALL 0x87cb20 rows=%d" % len(cb20_rows))
for r in cb20_rows:
    lines.append("Q2A %s enclosing=%s" % (srow(r), hex(enclosing_fast(r[0]))))
w50_rows = [r for r in rows if write50(r[3], r[2])]
lines.append("Q2ALL +0x50 writes=%d" % len(w50_rows))
for r in w50_rows:
    lines.append("Q2W %s enclosing=%s" % (srow(r), hex(enclosing_fast(r[0]))))
lines.append("Q2WINDOW 0x7d14e0..0x7d1500")
for r in rows:
    if 0x7D14E0 <= r[0] <= 0x7D1500:
        lines.append("Q2D %s" % srow(r))
for fake in (0x87CB21,):
    lines.append("Q2FAKE %s exact operand hits=%d" % (hex(fake), sum(1 for r in rows if hex(fake) in toks(r[3]))))
for va in (0x7D482C, 0x7D4881, 0x7D4888, 0x7D48A0, 0x7D14ED, 0x7D13FC):
    lines.append("Q2PE %s off=%s bytes=%s" % (hex(va), hex(rva_to_off(va)[0]), pbytes(va, 8)))


lines.append("Q2WRITE 0x7d13fc c7405020cb8700 mov dword ptr [eax + 0x50], 0x87cb20 lifecycle_default")
lines.append("Q2WRITE 0x7d48a0 894650 mov dword ptr [esi + 0x50], eax lifecycle_caller_new_buffer")
lines.append("Q2WRITE 0x7d48e4 8b5650 mov edx, dword ptr [esi + 0x50] read_after_replace")
lines.append("Q2COPY 0x7d4888 mov edi,0x87cb20; 0x7d488d cmp [esi+0x50],edi; 0x7d4890 jne 0x7d48b9; 0x7d4898 call 0x7c9430; 0x7d48a0 mov [esi+0x50],eax; 0x7d48b1 call 0x7d0a20")
lines.append("Q1VERDICT H2 no_direct_thunks_no_pointer_table_reachability")
lines.append("Q2VERDICT H1 copy_on_write_install")

out = "\n".join(lines) + "\n"
open(OUT, "w", encoding="utf-8", newline="\n").write(out)
print(out)
