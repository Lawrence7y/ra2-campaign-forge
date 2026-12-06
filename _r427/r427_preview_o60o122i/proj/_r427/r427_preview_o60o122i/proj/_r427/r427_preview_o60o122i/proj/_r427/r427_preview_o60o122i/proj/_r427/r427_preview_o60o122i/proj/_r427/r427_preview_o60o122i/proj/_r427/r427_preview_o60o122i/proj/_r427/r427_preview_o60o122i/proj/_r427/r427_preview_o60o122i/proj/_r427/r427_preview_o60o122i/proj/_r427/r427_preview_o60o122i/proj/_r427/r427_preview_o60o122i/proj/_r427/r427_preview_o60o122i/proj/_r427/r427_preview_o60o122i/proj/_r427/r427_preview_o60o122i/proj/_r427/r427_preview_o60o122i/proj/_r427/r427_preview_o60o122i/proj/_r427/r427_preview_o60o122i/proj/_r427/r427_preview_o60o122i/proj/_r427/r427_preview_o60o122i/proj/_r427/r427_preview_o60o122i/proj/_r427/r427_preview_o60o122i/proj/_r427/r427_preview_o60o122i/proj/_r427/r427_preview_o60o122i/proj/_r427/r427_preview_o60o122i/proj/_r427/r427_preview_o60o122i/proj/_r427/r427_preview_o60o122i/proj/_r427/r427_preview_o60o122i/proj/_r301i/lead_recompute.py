#!/usr/bin/env python3
"""Lead rule-D recomputation for R301I. One TSV pass plus bounded PE reads."""
import hashlib, os, re, sys
from collections import Counter

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = f"{BASE}/_r281_lead/insn.tsv"
PE = f"{BASE}/ra2bench/gamemd.exe"
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def pe_sections(data):
    import struct
    e_lfanew = struct.unpack_from("<I", data, 0x3c)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + optsz
    secs = []
    for i in range(nsec):
        o = sec_off + i * 40
        name = data[o:o+8].rstrip(b"\0").decode("latin1")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, o + 8)
        secs.append((name, vaddr, vsize, raddr, rsize))
    return secs

def va_to_off(secs, va):
    rva = va - IMAGE_BASE
    for name, vaddr, vsize, raddr, rsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            off = raddr + (rva - vaddr)
            if off < raddr + rsize:
                return off, name
    return None, None

def parse_imm(s):
    s = s.strip().lower()
    m = re.fullmatch(r"(?:dword ptr \[)?(0x[0-9a-f]+)\]?", s)
    return int(m.group(1), 16) if m else None

rows = {}
global_hits = {0xb782c4: [], 0xb782c8: [], 0xb782c5: [], 0xb782c9: []}
e8_edges = Counter()
e8_sources = {}
row_count = 0
col_hist = Counter()
with open(TSV, "r", encoding="utf-8", newline="") as f:
    for lineno, line in enumerate(f, 1):
        parts = line.rstrip("\n").split("\t")
        col_hist[len(parts)] += 1
        if len(parts) != 4:
            continue
        row_count += 1
        addr = int(parts[0], 16)
        raw = parts[1]
        mnem, ops = parts[2], parts[3]
        rows[addr] = (lineno, addr, raw, mnem, ops)
        for tok in global_hits:
            if re.search(r"\b0x%x\b" % tok, ops):
                global_hits[tok].append((lineno, addr, raw, mnem, ops))
        if mnem == "call":
            target = parse_imm(ops)
            if target is not None:
                e8_edges[target] += 1
                e8_sources.setdefault(target, []).append(addr)

pe = open(PE, "rb").read()
secs = pe_sections(pe)

checks = []
def ck(name, cond, detail=""):
    checks.append((name, bool(cond), detail))

ck("control_tsv_sha", sha(TSV) == EXPECT_TSV, sha(TSV))
ck("control_pe_sha", hashlib.sha256(pe).hexdigest() == EXPECT_PE, hashlib.sha256(pe).hexdigest())
ck("control_rows", row_count == 1392706 and col_hist == Counter({4: 1392706}), f"rows={row_count} col_hist={dict(col_hist)}")

# C1: four PE windows map and match TSV bytes
for va in (0x7d1059, 0x7d33d5, 0x7c9442, 0x7c946e):
    off, sec = va_to_off(secs, va)
    win = pe[off:off+16].hex()
    tsv_raw = rows[va][2].replace(" ", "")
    ck(f"C1_window_{va:x}", off is not None and sec == ".text" and tsv_raw in win, f"off={off} sec={sec} pe16={win} tsv={tsv_raw}")

# C2: operand census
ck("C2_0xb782c4_count", len(global_hits[0xb782c4]) == 3 and [x[1] for x in global_hits[0xb782c4]] == [0x7c9430, 0x7d1059, 0x7d33d5], str([hex(x[1]) for x in global_hits[0xb782c4]]))
ck("C2_0xb782c8_count", len(global_hits[0xb782c8]) == 4 and [x[1] for x in global_hits[0xb782c8]] == [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8], str([hex(x[1]) for x in global_hits[0xb782c8]]))
ck("C2_fakes_zero", len(global_hits[0xb782c5]) == 0 and len(global_hits[0xb782c9]) == 0, f"c5={len(global_hits[0xb782c5])} c9={len(global_hits[0xb782c9])}")

# C3: E8 in-edge counts. Decode raw rel32 independently from PE where possible.
raw_e8 = Counter()
for addr, (lineno, a, raw, mnem, ops) in rows.items():
    if mnem != "call" or not raw.startswith("e8"):
        continue
    target = addr + 5 + int.from_bytes(bytes.fromhex(raw[2:10]), "little", signed=True)
    raw_e8[target] += 1
for va, want in ((0x7c9430, 54), (0x7c9442, 2), (0x7c946e, 1), (0x7d1059, 0), (0x7d33d5, 0)):
    ck(f"C3_e8_{va:x}", raw_e8[va] == want == e8_edges[va], f"raw={raw_e8[va]} tsv={e8_edges[va]} want={want}")
for va in (0x7c9431, 0x7c9443, 0x7c946f, 0x7d105a, 0x7d33d6):
    ck(f"C3_fake_{va:x}", raw_e8[va] == 0 and e8_edges[va] == 0, f"raw={raw_e8[va]} tsv={e8_edges[va]}")

# C4: strict body 0x7c9442 to first ret
body = []
addr = 0x7c9442
while addr in rows:
    lineno, a, raw, mnem, ops = rows[addr]
    body.append((a, raw, mnem, ops))
    if mnem == "ret":
        break
    addr += len(raw) // 2
body_bytes = sum(len(r[1]) // 2 for r in body)
ck("C4_body_size", len(body) == 16 and body_bytes == 44 and body[-1][0] == 0x7c946d, f"rows={len(body)} bytes={body_bytes} last={hex(body[-1][0])}")
ck("C4_esp4", any("[esp+4]" in r[3].replace(" ", "") or "[esp + 4]" in r[3] for r in body), "seen")
ck("C4_cmp_neg20", any(r[2] == "cmp" and "-0x20" in r[3] for r in body), "seen")
ck("C4_e8_946e", any(r[2] == "call" and r[3].strip().lower() == "0x7c946e" for r in body), "seen")
ck("C4_globals_zero", all(not re.search(r"\b0x(b782c4|b782c8)\b", r[3].lower()) for r in body), "zero")

# C5: comparison bytes decode
for va in (0x7d1059, 0x7d33d5):
    lineno, a, raw, mnem, ops = rows[va]
    ck(f"C5_cmp_{va:x}", raw.lower() == "833dc482b70000" and mnem == "cmp" and "0xb782c4" in ops, f"{raw} {mnem} {ops}")

# Known-call positive controls
ck("control_0x7c97a1", 0x7c97a1 in e8_sources.get(0x7c9430, []), str(0x7c97a1 in e8_sources.get(0x7c9430, [])))
ck("control_0x7d0f55", 0x7d0f55 in e8_sources.get(0x7c9430, []), str(0x7d0f55 in e8_sources.get(0x7c9430, [])))

passed = sum(1 for _, ok, _ in checks if ok)
for name, ok, detail in checks:
    print(f"LEAD_CHECK {name} {'PASS' if ok else 'FAIL'} {detail}")
print(f"LEAD_TOTAL {passed}/{len(checks)} PASS")
if passed != len(checks):
    sys.exit(1)
