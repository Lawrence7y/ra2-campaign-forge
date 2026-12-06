#!/usr/bin/env python3
"""Lead rule-D recomputation for R300J. One TSV pass plus bounded PE reads."""
import hashlib, os, re, struct, sys
from collections import Counter

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = f"{BASE}/_r281_lead/insn.tsv"
PE = f"{BASE}/ra2bench/gamemd.exe"
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
CHECKS = []
def ck(name, got, want):
    ok = got == want
    CHECKS.append((name, ok, got, want))
    print(("PASS" if ok else "FAIL"), name, "got", repr(got), "want", repr(want))
    return ok

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def pe_sections(data):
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

ck("PE sha256", sha(PE), EXPECT_PE)
ck("TSV sha256", sha(TSV), EXPECT_TSV)
with open(PE, "rb") as f:
    pedata = f.read()
secs = pe_sections(pedata)
ck("PE section count", len(secs) >= 3, True)

ADDRS = [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8, 0x7d06b0, 0x7d0710,
         0x7c8de0, 0x7c8e1d, 0x7c8e50, 0x7c943a, 0x7c9430, 0x7d1059]
windows = {}
for va in ADDRS:
    off, sec = va_to_off(secs, va)
    ck(f"VA 0x{va:x} maps", off is not None, True)
    if off is not None:
        windows[va] = pedata[off:off+16].hex()

rows = {}
tokens = {0xb782c8: [], 0xb782c9: [], 0xb782c7: [], 0xb782c4: [], 0xb782c5: [],
          0xb78bc0: [], 0xb78bbc: []}
e8_targets = Counter()
e8_sources = {}
gate_body = []
caller_body = []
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
        mnem = parts[2]
        ops = parts[3]
        rows[addr] = (lineno, raw, mnem, ops)
        for tok in tokens:
            if re.search(rf"(?<![0-9a-f])0x{tok:x}(?![0-9a-f])", ops, re.I):
                tokens[tok].append((addr, lineno, mnem, ops))
        if mnem == "call" and raw.startswith("e8") and len(raw) == 10:
            rel = struct.unpack("<i", bytes.fromhex(raw[2:]))[0]
            tgt = (addr + 5 + rel) & 0xffffffff
            e8_targets[tgt] += 1
            e8_sources.setdefault(tgt, []).append(addr)
        if 0x7d0690 <= addr <= 0x7d0730:
            gate_body.append((lineno, addr, raw, mnem, ops))
        if 0x7c8d80 <= addr <= 0x7c8f00:
            caller_body.append((lineno, addr, raw, mnem, ops))

ck("TSV decoded row count", row_count, 1392706)
ck("TSV column histogram", dict(col_hist), {4: 1392706})
for tok, expect in [(0xb782c8, 4), (0xb782c4, 3), (0xb782c5, 0), (0xb782c9, 0), (0xb782c7, 0)]:
    ck(f"token 0x{tok:x} count", len(tokens[tok]), expect)
ck("0xb782c8 addresses", sorted(a for a, _, _, _ in tokens[0xb782c8]),
   [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8])
ck("0xb782c4 addresses", sorted(a for a, _, _, _ in tokens[0xb782c4]),
   [0x7c9430, 0x7d1059, 0x7d33d5])
for va in [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8, 0x7c9430, 0x7d1059]:
    off, sec = va_to_off(secs, va)
    ck(f"PE-TSV byte match 0x{va:x}", rows[va][1] == pedata[off:off+len(rows[va][1])//2].hex(), True)
ck("E8 in-edges 0x7c9442", e8_targets[0x7c9442], 2)
ck("E8 in-edges 0x7c9442 sources", sorted(e8_sources.get(0x7c9442, [])), [0x7c8e1d, 0x7c943a])
ck("E8 in-edges fake 0x7c9443", e8_targets[0x7c9443], 0)
ck("E8 in-edges 0x7d06e8", e8_targets[0x7d06e8] > 0, True)
ck("E8 in-edges fake 0x7d06e9", e8_targets[0x7d06e9], 0)
ck("E8 in-edges 0x7c9430", e8_targets[0x7c9430], 54)
ck("E8 in-edges fake 0x7c9431", e8_targets[0x7c9431], 0)
ck("gate body rows present", len(gate_body) > 0, True)
ck("caller body rows present", len(caller_body) > 0, True)
pe_rets = [0x7d06e0+i for i in range(0x30) if pedata[va_to_off(secs, 0x7d06e0)[0]+i] == 0xc3]
ck("PE rets in gate window", [hex(a) for a in pe_rets], ["0x7d06e1", "0x7d06e7", "0x7d06ff", "0x7d0702"])
ck("0x7d06e2 is separate one-instruction body", rows[0x7d06e1][2], "ret")
caller_ret_rows = [a for _, a, _, mnem, _ in caller_body if mnem == "ret"]
ck("caller body has ret after call", any(a > 0x7c8e1d for a in caller_ret_rows), True)
positive_a = all(a in rows for a in [0x7d06ca, 0x7d06d2, 0x7d06e2, 0x7d06e8])
ck("positive controls gate operands", positive_a, True)
ck("positive control second caller", 0x7c8e1d in rows, True)
ck("positive control internal edge", 0x7c943a in rows, True)

passed = sum(1 for _, ok, _, _ in CHECKS if ok)
total = len(CHECKS)
print(f"R300J LEAD_RULE_D {passed}/{total} PASS")
with open(f"{BASE}/_r300j/lead_recompute_run.txt", "w", encoding="utf-8", newline="\n") as f:
    f.write(f"R300J LEAD_RULE_D {passed}/{total} PASS\n")
    for name, ok, got, want in CHECKS:
        f.write(f"{'PASS' if ok else 'FAIL'}\t{name}\tgot={got!r}\twant={want!r}\n")
sys.exit(0 if passed == total else 1)
