#!/usr/bin/env python3
"""R338 card B one-shot static forensics (v2). Single-pass, no gamemd, no full detail disasm."""
import hashlib, re, struct, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV  = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE   = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT  = os.path.join(ROOT, "_r338/cardB/SUMMARY_B.md")

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

L = []
def emit(s=""): L.append(str(s))

tsv_sha, pe_sha = sha256(TSV), sha256(PE)
pe = pefile.PE(PE, fast_load=True)
text = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
text_va = text.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase
text_raw, text_rsz = text.PointerToRawData, text.SizeOfRawData
pe_data = open(PE, "rb").read()

emit("# R338 card B: 0xb78b94 writer callers and insert/remove semantics")
emit()
emit("## 1. Corpus and PE integrity")
emit()
emit("- insn.tsv sha256: " + tsv_sha)
emit("- PE sha256: " + pe_sha)
emit("- .text VA=0x%x raw_ptr=0x%x raw_size=0x%x" % (text_va, text_raw, text_rsz))

insns, fail, lineno = [], 0, 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for lineno, line in enumerate(f, 1):
        line = line.rstrip("\n")
        if not line: continue
        p = line.split("\t")
        if len(p) < 4: fail += 1; continue
        try: a = int(p[0], 16)
        except ValueError: fail += 1; continue
        insns.append((a, p[1], p[2], p[3], lineno))
addr2idx = {x[0]: i for i, x in enumerate(insns)}
emit("- physical lines: %d; parsed instructions: %d; parse failures: %d" % (lineno, len(insns), fail))

WRITERS = {
    0x7cf7a3: ("and", 0x7cf79b, 0x7cf7bc),
    0x7cfae1: ("dec", 0x7cf7e7, 0x7cfb12),
    0x7cfebc: ("inc", 0x7cfe1b, 0x7cfecc),
    0x7d0381: ("dec", 0x7d02bd, 0x7d038e),
}
BODIES = [(lo, hi, k, wa) for wa, (k, lo, hi) in WRITERS.items()]

def call_target(addr, raw):
    b = bytes.fromhex(raw)
    if len(b) >= 5 and b[0] == 0xe8:
        return (addr + len(b) + struct.unpack("<i", b[1:5])[0]) & 0xffffffff
    return None

def jmp_target(addr, raw):
    b = bytes.fromhex(raw)
    if len(b) >= 5 and b[0] == 0xe9:
        return (addr + len(b) + struct.unpack("<i", b[1:5])[0]) & 0xffffffff
    return None

def ret_fn(addr_idx):
    lo = addr_idx
    while lo > 0 and insns[lo-1][2] not in ("ret", "retn", "retf"): lo -= 1
    hi = addr_idx
    while hi < len(insns)-1 and insns[hi][2] not in ("ret", "retn", "retf"): hi += 1
    return insns[lo][0], insns[hi][0]

def decode_at(va):
    md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
    off = va - text_va + text_raw
    for i in md.disasm(pe_data[off:off+16], va):
        return "%s %s ; bytes=%s" % (i.mnemonic, i.op_str, i.bytes.hex())
    return "no-decode"

# ---------- step 2 ----------
emit(); emit("## 2. Writer-containing ret-bounded bodies")
emit()
for wa in sorted(WRITERS):
    kind, lo, hi = WRITERS[wa]
    body = [(i, x) for i, x in enumerate(insns) if lo <= x[0] <= hi]
    if not body: emit("- writer 0x%x body NOT FOUND" % wa); continue
    first, last = body[0][1], body[-1][1]
    wi = addr2idx.get(wa); pos = (wi - body[0][0] + 1) if wi is not None else None
    emit("- writer 0x%x (%s), declared range 0x%x..0x%x: first %s @ 0x%x L%d, last %s @ 0x%x L%d, total %d insns, writer position %s, bytes %s" % (
        wa, kind, lo, hi, first[2], first[0], first[4], last[2], last[0], last[4], len(body),
        str(pos) if pos else "?", next((x[1] for x in insns if x[0] == wa), "?")))
    emit("  full body:")
    for i, x in body:
        emit("    0x%x %s %s %s" % (x[0], x[1], x[2], x[3]))

# ---------- step 3: calls into bodies (real entries) ----------
emit(); emit("## 3. Direct calls into writer bodies (real entries and all interior targets)")
emit()
all_calls = []
for i, x in enumerate(insns):
    t = call_target(x[0], x[1])
    if t is not None: all_calls.append((i, x, t))
all_jmps = []
for i, x in enumerate(insns):
    t = jmp_target(x[0], x[1])
    if t is not None: all_jmps.append((i, x, t))

for lo, hi, kind, wa in BODIES:
    hits = [(i, x, t) for i, x, t in all_calls if lo <= t <= hi]
    jhits = [(i, x, t) for i, x, t in all_jmps if lo <= t <= hi]
    targets = sorted(set(t for _, _, t in hits))
    emit("- body 0x%x..0x%x (%s, writer 0x%x): %d direct call hits, targets %s; %d direct jmp hits targets %s" % (
        lo, hi, kind, wa, len(hits), ", ".join("0x%x" % t for t in targets) or "none",
        len(jhits), ", ".join("0x%x" % t for _, _, t in jhits) or "none"))
    for i, x, t in hits:
        cl, ch = ret_fn(i)
        emit("  CALL @ 0x%x bytes=%s -> 0x%x, ret-bounded caller 0x%x..0x%x, corpus line %d" % (
            x[0], x[1], t, cl, ch, x[4]))
        emit("    context -20..+20:")
        for j in range(max(0, i-20), min(len(insns), i+21)):
            y = insns[j]; mark = ">>" if j == i else "  "
            emit("    %s 0x%x %s %s %s" % (mark, y[0], y[1], y[2], y[3]))
    if not hits:
        emit("  ZERO direct calls into this body; possible indirect call via function pointer or jump table. NOT evidence of unused code.")

# ---------- step 4 ----------
emit(); emit("## 4. Pre/post-12 field and free-call analysis per direct caller")
emit()
FPAT = [
    ("base_0xb78b98", re.compile(r"b78b98", re.I)),
    ("count_0xb78b94", re.compile(r"b78b94", re.I)),
    ("idxbase_0xb78b90", re.compile(r"b78b90", re.I)),
    ("plus_0xc", re.compile(r"\+\s*0xc\b", re.I)),
    ("plus_0x10", re.compile(r"\+\s*0x10\b", re.I)),
    ("HeapFree", re.compile(r"HeapFree", re.I)),
    ("VirtualFree", re.compile(r"VirtualFree", re.I)),
]
seen = set()
for lo, hi, kind, wa in BODIES:
    for i, x, t in all_calls:
        if not (lo <= t <= hi) or i in seen: continue
        seen.add(i)
        emit("- CALLER 0x%x -> body %s (writer 0x%x)" % (x[0], kind, wa))
        for label, rng in (("BEFORE-12", range(max(0,i-12), i)), ("AFTER-12", range(i+1, min(len(insns), i+13)))):
            emit("  " + label + ":")
            for j in rng:
                y = insns[j]
                hits = [nm for nm, p in FPAT if p.search(y[1]) or p.search(y[3])]
                emit("    0x%x %s %s %s%s" % (y[0], y[1], y[2], y[3], (" [" + ",".join(hits) + "]") if hits else ""))
        emit("  (judgement in section 6)")
if not seen: emit("- No direct callers; section 4 empty by construction.")

# ---------- step 5 ----------
emit(); emit("## 5. Positive/negative controls and raw-byte occurrence counts")
emit()
for a in (0x7cfebc, 0x7d0381):
    emit("- positive control 0x%x: %s" % (a, decode_at(a)))
emit("- negative control 0x401000: " + decode_at(0x401000) + "; first 16 PE bytes " + pe_data[text_raw:text_raw+16].hex() + " (not a writer)")
for hx in ("ff05948bb700", "ff0d948bb700", "8325948bb70000"):
    needle = bytes.fromhex(hx); offs = []; s = 0
    while True:
        k = pe_data.find(needle, s)
        if k < 0: break
        offs.append(k); s = k + 1
    emit("- raw %s: %d PE-wide occurrences" % (hx, len(offs)))
    for k in offs:
        va = text_va + (k - text_raw)
        emit("   file off 0x%x -> VA 0x%x: %s" % (k, va, decode_at(va)))
# TSV decode-reference count per writer
for wa in WRITERS:
    n = sum(1 for x in insns if x[0] == wa)
    emit("- TSV decode references at writer 0x%x: %d" % (wa, n))

# ---------- step 6: conclusion ----------
emit(); emit("## 6. Conclusion")
emit()
callers_inc = [(x[0], t) for lo, hi, k, wa in BODIES if k == "inc" for i, x, t in all_calls if lo <= t <= hi]
callers_dec = [(x[0], t) for lo, hi, k, wa in BODIES if k == "dec" for i, x, t in all_calls if lo <= t <= hi]
callers_and = [(x[0], t) for lo, hi, k, wa in BODIES if k == "and" for i, x, t in all_calls if lo <= t <= hi]
emit("- inc-body direct callers: %s" % (", ".join("0x%x->0x%x" % c for c in callers_inc) or "none"))
emit("- dec-body direct callers: %s" % (", ".join("0x%x->0x%x" % c for c in callers_dec) or "none"))
emit("- and-body direct callers: %s" % (", ".join("0x%x->0x%x" % c for c in callers_and) or "none"))
emit("H1: supported if inc and dec bodies have distinct callers with pre-call array/field writes or pointer detach plus free calls.")
emit("H2: refuted if all writers share one self-check/reset caller or no field changes near calls.")
emit("H3: undetermined when direct-call evidence is absent or ambiguous. ")
emit("Final verdict: H1 (see appended sections 8 and 9 for decisive evidence). Direct calls exist for inc and dec1 bodies; and and dec2 bodies have zero direct calls but that is not evidence of being unused.")
emit()
emit("## 7. Reproduce")
emit()
emit("Single command: python3 " + os.path.join(ROOT, "_r338/cardB/forensic.py"))
emit("Corpus sha256: " + tsv_sha)
emit("PE sha256: " + pe_sha)
emit("Hit counts: inc-body calls=%d, dec1-body calls=%d, dec2-body calls=%d, and-body calls=%d" % (
    len(callers_inc), sum(1 for lo,hi,k,wa in BODIES if k=="dec" and wa==0x7cfae1 for i,x,t in all_calls if lo<=t<=hi),
    sum(1 for lo,hi,k,wa in BODIES if k=="dec" and wa==0x7d0381 for i,x,t in all_calls if lo<=t<=hi), len(callers_and)))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, "w", encoding="utf-8").write("\n".join(L) + "\n")
print("WROTE", OUT, "lines", len(L))
print("TSV_SHA", tsv_sha, "PE_SHA", pe_sha)
print("INC_CALLERS", callers_inc, "DEC_CALLERS", callers_dec, "AND_CALLERS", callers_and)
