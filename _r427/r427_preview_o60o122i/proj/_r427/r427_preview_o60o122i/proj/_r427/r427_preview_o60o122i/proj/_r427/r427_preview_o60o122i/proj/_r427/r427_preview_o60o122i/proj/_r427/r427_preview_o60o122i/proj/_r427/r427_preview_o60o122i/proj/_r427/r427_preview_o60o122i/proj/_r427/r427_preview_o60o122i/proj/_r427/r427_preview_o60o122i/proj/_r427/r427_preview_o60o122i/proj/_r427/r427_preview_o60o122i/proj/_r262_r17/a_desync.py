#!/usr/bin/env python3
import os
import re
import sys
import json
import random
import subprocess
from array import array

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
DUMP = "/tmp/text_r262_a.txt"
OUTJ = os.path.join(ROOT, "_r262_r17/A_desync.json")
OUTT = os.path.join(ROOT, "_r262_r17/A_desync.txt")
OBJDUMP = "/usr/bin/i686-w64-mingw32-objdump"
TEXT_LO = 0x401000
TEXT_HI = 0x7e038c
SIZE = TEXT_HI - TEXT_LO + 1

# single full .text objdump, regenerated here
with open(DUMP, "w") as fh:
    proc = subprocess.run(
        ["timeout", "900", OBJDUMP, "-d", "-M", "intel", "--section=.text", EXE],
        stdout=fh, stderr=subprocess.PIPE)
if proc.returncode != 0:
    print("OBJDUMP_FAILED rc=%d stderr=%s" % (
        proc.returncode, proc.stderr.decode(errors="replace")[:400]))
    sys.exit(1)

LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\t(.*)$")
HEXBYTES_RE = re.compile(r"^[0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*$")
CALLJMP_RE = re.compile(r"^(call|jmp)\s+(?:0x)?([0-9a-fA-F]+)(?![0-9a-fA-F])", re.I)

starts = array("I")
start_set = set()
covered = bytearray(SIZE)
first_addr = None
first_text = None
cur_start = None
cur_len = 0
insn_count = 0
cont_count = 0

def mark(a, n):
    lo = max(a, TEXT_LO)
    hi = min(a + n - 1, TEXT_HI)
    if lo <= hi:
        covered[lo - TEXT_LO: hi - TEXT_LO + 1] = b"\x01" * (hi - lo + 1)

# pass 1: stream instruction starts and byte coverage
with open(DUMP, "r", errors="replace") as fh:
    for line in fh:
        m = LINE_RE.match(line)
        if not m:
            continue
        a = int(m.group(1), 16)
        parts = m.group(2).split("\t")
        bfield = parts[0].strip()
        if not HEXBYTES_RE.match(bfield):
            continue
        nb = len(bfield.split())
        op = parts[1].strip() if len(parts) > 1 else ""
        if op:
            starts.append(a)
            start_set.add(a)
            insn_count += 1
            if first_addr is None:
                first_addr = a
                first_text = op
            cur_start = a
            cur_len = nb
        else:
            cont_count += 1
        mark(a, nb)

# pass 2: stream direct call/jmp targets
targets = []
with open(DUMP, "r", errors="replace") as fh:
    for line in fh:
        m = LINE_RE.match(line)
        if not m:
            continue
        parts = m.group(2).split("\t")
        if len(parts) < 2:
            continue
        mm = CALLJMP_RE.match(parts[1].strip())
        if mm:
            targets.append(int(mm.group(2), 16))

targets_total = len(targets)
inside = [t for t in targets if TEXT_LO <= t <= TEXT_HI]
killed_raw = [t for t in inside if t not in start_set]
killed_set = set(killed_raw)
killed_sorted = sorted(killed_set)
pct = (100.0 * len(killed_raw) / len(inside)) if inside else 0.0

# cluster with gap <= 8 bytes
regions = []
if killed_sorted:
    lo = prev = killed_sorted[0]
    cnt = 1
    for x in killed_sorted[1:]:
        if x - prev <= 8:
            cnt += 1
        else:
            regions.append([lo, prev, prev - lo + 1, cnt])
            lo = x
            cnt = 1
        prev = x
    regions.append([lo, prev, prev - lo + 1, cnt])

def aligned(G):
    r = subprocess.run(
        [OBJDUMP, "-d", "-M", "intel", "--start-address=%d" % G,
         "--stop-address=%d" % (G + 16), EXE],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    insns = []
    for line in r.stdout.splitlines():
        m = LINE_RE.match(line)
        if not m:
            continue
        parts = m.group(2).split("\t")
        if len(parts) > 1 and parts[1].strip():
            insns.append({"addr": int(m.group(1), 16),
                          "bytes": parts[0].strip(),
                          "text": parts[1].strip()})
    return r.returncode, insns

# positive control: aligned bytes at 0x42ff80
rc42, insns42 = aligned(0x42ff80)
b42 = " ".join(insns42[0]["bytes"].split()[:2]) if insns42 else ""

# pass 3: sweep context around each region's first killed target
ctx = [[] for _ in regions]
if regions:
    cranges = [(r[0] - 16, r[0] + 16) for r in regions]
    with open(DUMP, "r", errors="replace") as fh:
        for line in fh:
            m = LINE_RE.match(line)
            if not m:
                continue
            a = int(m.group(1), 16)
            for i, (lo, hi) in enumerate(cranges):
                if lo <= a <= hi:
                    if len(ctx[i]) < 24:
                        ctx[i].append(line.rstrip("\n"))
                    break

region_json = []
for i, (lo, hi, span, cnt) in enumerate(regions):
    rc, insns = aligned(lo)
    region_json.append({
        "lo": lo, "lo_hex": hex(lo),
        "hi": hi, "hi_hex": hex(hi),
        "len": span, "killed_targets": cnt,
        "example": {
            "G": lo, "G_hex": hex(lo),
            "aligned_insns": insns[:2],
            "sweep_lines": ctx[i]
        }
    })

# uncovered bytes under linear sweep coverage
uncovered = []
i = 0
while i < SIZE:
    if covered[i] == 0:
        j = i
        while j < SIZE and covered[j] == 0:
            j += 1
        uncovered.append([TEXT_LO + i, TEXT_LO + j - 1, j - i])
        i = j
    else:
        i += 1
uncovered_bytes = sum(x[2] for x in uncovered)

# negative controls
n_total = len(starts)
in_idx = [(i * n_total) // 200 for i in range(200)]
in_hits = sum(1 for idx in in_idx if starts[idx] in start_set)
rnd = random.Random(20261130)
fake = {TEXT_LO + 8 * rnd.randrange(0, (SIZE + 7) // 8) for _ in range(200)}
while len(fake) < 200:
    fake.add(TEXT_LO + 8 * rnd.randrange(0, (SIZE + 7) // 8))
fake_hits = sum(1 for a in fake if a in start_set)
fake_pct = 100.0 * fake_hits / len(fake)

selftest = {
    "first_insn_addr": first_addr,
    "first_insn_text": first_text,
    "first_insn_ok": bool(first_addr == TEXT_LO and
                          re.sub(r"\s+", " ", first_text or "").strip().upper() == "PUSH EBX"),
    "0x42ff80_not_start": 0x42ff80 not in start_set,
    "0x42ff81_start": 0x42ff81 in start_set,
    "aligned_0x42ff80_first_two_bytes": b42,
    "aligned_0x42ff80_ok": bool(b42 == "33 c0"),
    "0x40b540_start": 0x40b540 in start_set,
    "negctl_in_set_total": 200,
    "negctl_in_set_hits": in_hits,
    "negctl_in_set_pct": 100.0 * in_hits / 200,
    "negctl_aligned8_total": len(fake),
    "negctl_aligned8_hits": fake_hits,
    "negctl_aligned8_pct": fake_pct
}
must_pass = ["first_insn_ok", "0x42ff80_not_start", "0x42ff81_start",
             "aligned_0x42ff80_ok", "0x40b540_start"]
selftest["all_pass"] = all(selftest[k] for k in must_pass)

counts = {
    "sweep_insns": insn_count,
    "continuation_lines": cont_count,
    "targets_total": targets_total,
    "targets_inside_text": len(inside),
    "targets_not_in_sweep": len(killed_raw),
    "targets_not_in_sweep_unique": len(killed_set),
    "percentage": pct,
    "region_count": len(regions),
    "killed_targets_clustered": sum(r[3] for r in regions),
    "region_bytes_total": sum(r[2] for r in regions),
    "uncovered_bytes": uncovered_bytes,
    "uncovered_interval_count": len(uncovered)
}

ps = subprocess.run(["ps", "-eo", "comm=,pid="],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
residual = []
for line in ps.stdout.splitlines():
    f = line.split()
    if len(f) >= 2 and f[0] in ("objdump", "i686-w64-mingw32-objdump"):
        residual.append([f[1], f[0]])
counts["objdump_residual"] = len(residual)

payload = {
    "selftest": selftest,
    "counts": counts,
    "regions": region_json,
    "uncovered": uncovered
}
with open(OUTJ, "w") as fh:
    json.dump(payload, fh, indent=1, ensure_ascii=False)
    fh.write("\n")

lines = []
lines.append("A_DESYNC R262")
lines.append("TEXT_LO 4198400")
lines.append("TEXT_HI 8251276")
lines.append("SWEEP_INSNS %d" % insn_count)
lines.append("CONTINUATION_LINES %d" % cont_count)
lines.append("TARGETS_TOTAL %d" % targets_total)
lines.append("TARGETS_INSIDE_TEXT %d" % len(inside))
lines.append("TARGETS_NOT_IN_SWEEP %d" % len(killed_raw))
lines.append("TARGETS_NOT_IN_SWEEP_UNIQUE %d" % len(killed_set))
lines.append("PERCENT %.4f" % pct)
lines.append("REGION_COUNT %d" % len(regions))
lines.append("KILLED_CLUSTERED %d" % sum(r[3] for r in regions))
lines.append("REGION_BYTES_TOTAL %d" % sum(r[2] for r in regions))
lines.append("UNCOVERED_BYTES %d" % uncovered_bytes)
lines.append("UNCOVERED_INTERVALS %d" % len(uncovered))
lines.append("SELFTEST_FIRST %d %s %s" % (first_addr, first_text, selftest["first_insn_ok"]))
lines.append("SELFTEST_42FF80 %s %s %s" % (selftest["0x42ff80_not_start"],
                                            selftest["0x42ff81_start"], b42))
lines.append("SELFTEST_40B540 %s" % selftest["0x40b540_start"])
lines.append("SELFTEST_ALL %s" % selftest["all_pass"])
lines.append("NEGCTL_IN_SET %d %d %.4f" % (in_hits, 200, selftest["negctl_in_set_pct"]))
lines.append("NEGCTL_ALIGNED8 %d %d %.4f" % (len(fake), fake_hits, fake_pct))
lines.append("REGIONS")
for i, rg in enumerate(region_json[:24]):
    ex = rg["example"]
    al = " / ".join("%s %s" % (q["bytes"], q["text"]) for q in ex["aligned_insns"])
    sw = " / ".join(q for q in ex["sweep_lines"][:6])
    lines.append("R %d lo=%d hi=%d len=%d killed=%d G=%d ALIGNED=%s SWEEP=%s" % (
        i, rg["lo"], rg["hi"], rg["len"], rg["killed_targets"], ex["G"], al, sw))
lines.append("UNCOVERED")
for i, u in enumerate(uncovered[:24]):
    lines.append("U %d lo=%d hi=%d len=%d" % (i, u[0], u[1], u[2]))
lines.append("OBJDUMP_RESIDUAL %d" % len(residual))
lines.append("VERDICT: %d regions / %d killed targets / %d bytes" % (
    len(regions), sum(r[3] for r in regions), sum(r[2] for r in regions)))
with open(OUTT, "w") as fh:
    fh.write("\n".join(lines) + "\n")

print("SELFT %s" % selftest)
print("COUNTS %s" % counts)
print("REGIONS_FIRST5 %s" % region_json[:5])
print("UNCOVERED_FIRST10 %s" % uncovered[:10])
print("TXT_LINES %d" % len(lines))
if not selftest["all_pass"] or residual or len(lines) > 100:
    sys.exit(1)
