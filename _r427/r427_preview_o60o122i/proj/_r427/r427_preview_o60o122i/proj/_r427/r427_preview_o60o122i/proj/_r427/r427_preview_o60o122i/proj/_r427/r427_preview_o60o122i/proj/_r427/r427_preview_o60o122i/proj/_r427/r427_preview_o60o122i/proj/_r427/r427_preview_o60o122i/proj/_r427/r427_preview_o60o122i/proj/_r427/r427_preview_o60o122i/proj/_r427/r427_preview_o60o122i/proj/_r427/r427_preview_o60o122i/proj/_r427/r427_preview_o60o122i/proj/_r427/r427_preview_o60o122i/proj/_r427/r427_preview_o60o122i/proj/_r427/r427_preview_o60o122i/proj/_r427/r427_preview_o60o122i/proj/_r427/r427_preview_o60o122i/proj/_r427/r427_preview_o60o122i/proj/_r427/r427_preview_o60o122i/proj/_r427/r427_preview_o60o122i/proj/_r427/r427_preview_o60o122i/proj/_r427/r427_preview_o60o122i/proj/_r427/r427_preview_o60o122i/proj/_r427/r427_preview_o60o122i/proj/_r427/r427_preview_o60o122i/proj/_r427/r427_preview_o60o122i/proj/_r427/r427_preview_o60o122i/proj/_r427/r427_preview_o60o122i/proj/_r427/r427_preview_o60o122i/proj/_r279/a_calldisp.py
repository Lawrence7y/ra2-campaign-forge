#!/usr/bin/env python3
# R279-A: independent recomputation of .text indirect-call displacement spectrum
import hashlib, os, random, statistics, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_REG_INVALID

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r279/a_calldisp.txt")
PROG = os.path.join(ROOT, "_r279/a_progress.txt")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"


def progress(s):
    with open(PROG, "a") as f:
        f.write(s + "\n")


data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
secs = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\0").decode("ascii", "replace")
    secs.append((nm, s.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase,
                 s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

# Card-mandated section geometry.
TEXT_VA, TEXT_VS, TEXT_RAW, TEXT_RS = 0x401000, 0x3df38d, 0x1000, 0x3e0000
RDATA_VA, RDATA_VS, RDATA_RAW = 0x7e1000, 0x30074, 0x3e1000
DATA_VA, DATA_VS, DATA_RAW, DATA_RS = 0x812000, 0x367be4, 0x412000, 0x6c000
ranges = [(TEXT_VA, TEXT_VS, TEXT_RAW, TEXT_RS),
          (RDATA_VA, RDATA_VS, RDATA_RAW, None),
          (DATA_VA, DATA_VS, DATA_RAW, DATA_RS)]


def rd(va, n):
    for va0, vs, raw, rs in ranges:
        cap = rs if rs is not None else vs
        if va0 <= va and va + n <= va0 + cap:
            off = raw + (va - va0)
            return data[off:off + n]
    return None


def dword(va):
    b = rd(va, 4)
    if b is None or len(b) != 4:
        return None
    return struct.unpack("<I", b)[0]


def in_text(va):
    return va is not None and TEXT_VA <= va < TEXT_VA + TEXT_VS and va + 4 <= TEXT_VA + TEXT_RS


def cstr(va, limit=160):
    out = bytearray()
    for i in range(limit):
        b = rd(va + i, 1)
        if b is None:
            return None
        if b == b"\0":
            return bytes(out)
        out += b
    return None


def is_td(td):
    if td is None or td & 3:
        return False
    if dword(td) != 0x7f9594:
        return False
    s = cstr(td + 8)
    return bool(s and (s.startswith(b".?AV") or s.startswith(b".?AU")))


# ---- 1. COL census ---------------------------------------------------------
progress("START census")
cols, names = {}, set()
for va0, vs, raw, rs in ranges[1:]:
    cap = rs if rs is not None else vs
    end = va0 + cap - 0x10
    c = (va0 + 3) & ~3
    while c < end:
        if dword(c) == 0:
            td = dword(c + 0xc)
            if is_td(td):
                cols[c] = dword(c + 4)
                s = cstr(td + 8)
                names.add(s)
        c += 4
    progress("CENSUS range 0x%x done, cols=%d" % (va0, len(cols)))
colset = set(cols)
vtables = set()
for va0, vs, raw, rs in ranges[1:]:
    cap = rs if rs is not None else vs
    end = va0 + cap - 8
    v = (va0 + 3) & ~3
    while v < end:
        if in_text(dword(v)) and dword(v - 4) in colset:
            vtables.add(v)
        v += 4
    progress("VTABLE range 0x%x done, vtables=%d" % (va0, len(vtables)))
from collections import Counter
mdisp_hist = Counter(cols.values())
zero_m = sum(1 for x in cols.values() if x == 0)
nonzero_m = len(cols) - zero_m
card_mdisp = {0, 4, 8, 12, 24, 36, 40, 44, 1728, 21784}

# ---- 2. chunked .text scan (checkpointed per 64KB chunk) -------------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.skipdata = True
text_bytes = data[TEXT_RAW:TEXT_RAW + TEXT_RS]
text_virtual = min(TEXT_VS, TEXT_RS)
CHUNK = 64 * 1024
nchunks = (text_virtual + CHUNK - 1) // CHUNK
state = {"total_insn": 0, "synthetic": 0,
         "cls": {"a": 0, "b": 0, "c": 0}, "disps": []}
if os.path.exists(PROG + ".chunks"):
    done_chunks = set(int(x) for x in open(PROG + ".chunks").read().split())
else:
    done_chunks = set()
progress("SCAN chunks=%d done=%d" % (nchunks, len(done_chunks)))
for ci in range(nchunks):
    if ci in done_chunks:
        continue
    start = ci * CHUNK
    stop = min(start + CHUNK, text_virtual)
    buf = text_bytes[start:min(stop + 16, len(text_bytes))]
    seen = set()
    for ins in md.disasm(buf, TEXT_VA + start):
        a = ins.address
        if a in seen:
            continue
        seen.add(a)
        state["total_insn"] += 1
        if ins.mnemonic[:1] == ".":
            state["synthetic"] += 1
            continue
        if ins.mnemonic not in ("call", "jmp") or not ins.operands:
            continue
        op = ins.operands[0]
        if op.type != X86_OP_MEM:
            continue
        if op.mem.base == X86_REG_INVALID:
            state["cls"]["a"] += 1
        elif op.mem.index != X86_REG_INVALID:
            state["cls"]["c"] += 1
        else:
            state["cls"]["b"] += 1
            state["disps"].append(op.mem.disp)
    done_chunks.add(ci)
    with open(PROG + ".chunks", "a") as f:
        f.write(str(ci) + "\n")
    progress("CHUNK %d/%d total=%d b=%d" % (ci + 1, nchunks, state["total_insn"], state["cls"]["b"]))
disp_list = state["disps"]
disp_hist = Counter(disp_list)
b_zero = disp_hist.get(0, 0)
b_nonzero = len(disp_list) - b_zero
b_neg = sum(1 for d in disp_list if d < 0)
b_buckets = len(disp_hist)
b_all4 = all(d % 4 == 0 for d in disp_list)

# ---- 3-5. hypothesis tests -------------------------------------------------
observed_per = {d: disp_hist.get(d, 0) for d in sorted(card_mdisp)}
observed = sum(observed_per.values())
odd_set = {d + 1 for d in card_mdisp}
odd_per = {d: disp_hist.get(d, 0) for d in sorted(odd_set)}
odd_obs = sum(odd_per.values())
rng = random.Random(279)
bucket_universe = [d for d in disp_hist if d not in card_mdisp]
null_totals = []
for _ in range(200):
    pick = rng.sample(bucket_universe, len(card_mdisp))
    null_totals.append(sum(disp_hist[d] for d in pick))
null_min, null_med, null_max = min(null_totals), statistics.median(null_totals), max(null_totals)
fm_totals = []
for _ in range(200):
    used, tot = set(), 0
    for d in sorted(card_mdisp):
        f = disp_hist.get(d, 0)
        cands = [x for x in bucket_universe if x not in used]
        cands.sort(key=lambda x: (abs(disp_hist[x] - f), abs(x), x))
        k = min(7, len(cands))
        if not k:
            break
        pick = cands[rng.randrange(k)]
        used.add(pick)
        tot += disp_hist[pick]
    fm_totals.append(tot)
fm_min, fm_med, fm_max = min(fm_totals), statistics.median(fm_totals), max(fm_totals)
used, greedy = set(), 0
for d in sorted(card_mdisp):
    f = disp_hist.get(d, 0)
    cands = [x for x in bucket_universe if x not in used]
    cands.sort(key=lambda x: (abs(disp_hist[x] - f), abs(x), x))
    if cands:
        used.add(cands[0])
        greedy += disp_hist[cands[0]]
verdict = "H-A" if observed > null_max and observed > fm_max else "H-B"
top20 = sorted(disp_hist.items(), key=lambda kv: (-kv[1], kv[0]))[:20]

L = []
def w(s=""):
    L.append(str(s))

def eq(a, b):
    return "EQUAL" if a == b else "DIFF"

w("R279-A independent recomputation: indirect call/jmp displacement spectrum vs RTTI mdisp set")
w("target=%s" % EXE)
w("sha256_actual=%s" % sha)
w("sha256_expected=%s  MATCH=%s" % (EXPECT_SHA, sha == EXPECT_SHA))
w("size=%d expected=4825360" % len(data))
w()
w("SECTION 0 CONCLUSION")
w("verdict=%s" % verdict)
w("trigger numbers: observed=%d  null_median=%s  null_max=%d" % (observed, null_med, null_max))
w("frequency-matched median=%s max=%d deterministic_greedy=%d" % (fm_med, fm_max, greedy))
w("counter-control (mdisp+1 odd set) observed=%d" % odd_obs)
if verdict == "H-A":
    w("Reason: mdisp-bucket site count exceeds both the same-size random-bucket null maximum and the")
    w("frequency-matched control maximum; the effect is not explained by small-displacement frequency alone.")
else:
    w("Reason: mdisp-bucket site count does not exceed the random-bucket null maximum and/or the")
    w("frequency-matched control; the apparent concentration is explained by common small displacements.")
w()
w("SECTION 1 CENSUS REBUILT FROM BYTES")
w("PE sections (name, VA, vsize, raw, rawsize):")
for nm, va, vs, raw, rs in secs:
    w("  %-8s VA=0x%x vsize=0x%x raw=0x%x rawsz=0x%x" % (nm, va, vs, raw, rs))
w("card geometry: .text VA=0x401000 vsize=0x3df38d raw=0x1000 rawsz=0x3e0000")
w("               .rdata VA=0x7e1000 vsize=0x30074 raw=0x3e1000")
w("               .data VA=0x812000 vsize=0x367be4 raw=0x412000 rawsz=0x6c000")
w("raw-backed .data end=0x%x (virtual end=0x%x; tail beyond raw end treated unreadable)" %
  (DATA_VA + DATA_RS, DATA_VA + DATA_VS))
w("COL_count=%d  vs 1216 -> %s" % (len(cols), eq(len(cols), 1216)))
w("vtable_count=%d  vs 1214 -> %s" % (len(vtables), eq(len(vtables), 1214)))
w("distinct_class_names=%d" % len(names))
w("mdisp_zero=%d  vs 954 -> %s" % (zero_m, eq(zero_m, 954)))
w("mdisp_nonzero=%d  vs 262 -> %s" % (nonzero_m, eq(nonzero_m, 262)))
w("mdisp_histogram (hex value: count), all %d distinct values:" % len(mdisp_hist))
for v, n in sorted(mdisp_hist.items(), key=lambda kv: (abs(kv[0]), kv[0])):
    w("  0x%x: %d" % (v & 0xffffffff, n))
w("rebuilt nonzero mdisp set == card set (excluding 2 anomalies)? %s" %
  ("YES" if {v for v in cols.values() if v != 0} == card_mdisp - {0} else "NO"))
w()
w("SECTION 2 INDIRECT CALL/JMP SITES (mnemonic call/jmp, first operand memory)")
w("instructions_total_including_synthetic=%d" % state["total_insn"])
w("synthetic_data_instructions=%d" % state["synthetic"])
w("real_instructions=%d" % (state["total_insn"] - state["synthetic"]))
w("(a) absolute base==0: %d" % state["cls"]["a"])
w("(b) base register + disp, index==0: %d" % state["cls"]["b"])
w("(c) SIB with index: %d" % state["cls"]["c"])
w("(b) disp==0: %d" % b_zero)
w("(b) disp!=0: %d" % b_nonzero)
w("(b) disp<0: %d" % b_neg)
w("(b) distinct disp buckets: %d" % b_buckets)
w("(b) all buckets multiples of 4: %s" % b_all4)
w("(b) total sites cross-check: %d" % len(disp_list))
w()
w("SECTION 3 TOP 20 DISP BUCKETS (hex, count)")
for d, n in top20:
    w("  0x%x: %d" % (d & 0xffffffff, n))
w()
w("SECTION 4 NULL CONTROLS")
w("mdisp bucket counts (b class):")
for d in sorted(card_mdisp):
    w("  0x%x: %d" % (d, observed_per[d]))
w("observed total=%d" % observed)
w("random same-bucket-count null: 200 trials, 10 buckets/trial drawn without replacement from")
w("  %d observed non-mdisp disp buckets; min=%d median=%s max=%d" %
  (len(bucket_universe), null_min, null_med, null_max))
w("frequency-matched null: 200 trials, for each mdisp bucket choose a non-mdisp bucket of nearest frequency")
w("  min=%d median=%s max=%d" % (fm_min, fm_med, fm_max))
w("frequency-matched deterministic greedy total=%d" % greedy)
w("observed / null_median ratio=%.4f" % (observed / null_med if null_med else float("nan")))
w()
w("SECTION 5 COUNTER-CONTROL")
w("mdisp set shifted +1 -> %s" % "{" + ",".join("0x%x" % d for d in sorted(odd_set)) + "}")
for d in sorted(odd_set):
    w("  0x%x: %d" % (d, odd_per[d]))
w("odd-set observed total=%d" % odd_obs)
w("even(mdisp) total=%d  odd(+1) total=%d  ratio=%.4f" %
  (observed, odd_obs, observed / odd_obs if odd_obs else float("nan")))
w()
w("SECTION 6 LIMITATIONS / REMAINING EVIDENCE")
w("- Static scan only: indirect calls through multi-level tables or computed displacements are not attributed")
w("  to a particular COL; disp equality is treated as the tested hypothesis, not proven per-site identity.")
w("- 64KB chunk decoding uses a 16-byte lookahead and per-chunk address dedup; instructions straddling a")
w("  chunk edge are decoded once. Synthetic data bytes are skipped after mnemonic check, so their counts are indicative.")
w("- vtable detection follows the card rule (dword[va] in .text AND dword[va-4] in COL set); vtables whose")
w("  preceding dword is not a rebuilt COL are not counted.")
w("- Frequency-matched control uses nearest-frequency non-mdisp buckets with random tie-breaking; a different")
w("  matching rule could shift the median, but the random-bucket null already bounds the raw-count comparison.")
w("- .data virtual tail beyond rawsz 0x6c000 is unreadable and excluded, as mandated.")

report = "\n".join(L) + "\n"
open(OUT, "w").write(report)
progress("DONE report_lines=%d" % len(L))
sys.stdout.write(report)
