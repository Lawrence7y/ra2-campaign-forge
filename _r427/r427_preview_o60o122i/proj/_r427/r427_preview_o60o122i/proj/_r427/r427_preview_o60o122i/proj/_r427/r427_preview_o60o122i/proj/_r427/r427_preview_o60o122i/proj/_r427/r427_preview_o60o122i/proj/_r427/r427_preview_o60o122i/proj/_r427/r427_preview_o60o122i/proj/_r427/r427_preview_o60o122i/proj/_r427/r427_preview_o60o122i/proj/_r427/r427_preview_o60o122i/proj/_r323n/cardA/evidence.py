#!/usr/bin/env python3
# R323N CARD A executor: byte and call-site profile of six one-body-only
# MapSeedClass direct callees. Static-only: no gamemd.exe launch.
import hashlib
import json
import os
import re
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r323n/cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

TARGETS = [0x526420, 0x528E00, 0x734E60, 0x7C91D0, 0x7CA422, 0x7CA489]
SEED_BODIES = [(0x597760, 0x5979F4), (0x597A30, 0x597CF1), (0x597D60, 0x597F31)]
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_SYM = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
M32 = 0xFFFFFFFF
lines = []


def emit(s=""):
    lines.append(str(s))


def hx(v):
    return "0x%x" % v


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def row(addr):
    return ROWS.get(addr)


def rowstr(a):
    r = row(a)
    if r is None:
        return hx(a) + " [no exact decoded row]"
    return "%s\t%s\t%s\t%s" % (hx(a), r[0], r[1], r[2])


def is_ret(r):
    return r is not None and (r[1] == "ret" or r[1] == "retn" or r[1].startswith("ret "))


# ---- 1. Stream TSV once into int-address -> (bytes, mnemonic, operands) ----
ROWS = {}
bad = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for ln, line in enumerate(f, 1):
        if not line.strip():
            continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 4:
            bad.append((ln, len(parts)))
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            bad.append((ln, "addr"))
            continue
        ROWS[a] = (parts[1], parts[2], parts[3])

addrs = sorted(ROWS)
emit("=== SECTION 1: TSV CORPUS ===")
emit("TSV rows parsed: %d" % len(ROWS))
emit("TSV malformed rows skipped: %d" % len(bad))
emit("TSV address sorted: %s" % (addrs == sorted(addrs)))
emit("TSV columns: addr/bytes/mnemonic/operands")
emit("")

# ---- PE bytes ----
with open(PE, "rb") as f:
    pe_data = f.read()

# ---- symbols ----
with open(SYM, "r", encoding="utf-8") as f:
    sym = json.load(f)
classes = sym.get("classes", {})
vfunc_index = {}
for cname, cdata in classes.items():
    if not isinstance(cdata, dict):
        continue
    for vf in cdata.get("vfuncs", []):
        try:
            a = int(str(vf), 16)
        except ValueError:
            continue
        vfunc_index.setdefault(a, []).append(cname)
all_vfuncs = sorted(vfunc_index)
emit("=== SECTION 5: SYMBOL VFUNC INDEX ===")
emit("Classes: %d; distinct vfunc addresses: %d" % (len(classes), len(all_vfuncs)))
for t in TARGETS:
    names = vfunc_index.get(t, [])
    emit("%s named_vfunc=%s classes=%s" % (hx(t), bool(names), ",".join(names[:5]) if names else "-"))
emit("")

# ---- helpers ----
def strict_body(entry):
    """First ret/retn at or after entry within 256 bytes and before 0xcc padding run."""
    end = None
    padding = []
    for a in addrs:
        if a < entry:
            continue
        if a > entry + 0x100:
            break
        r = ROWS[a]
        if r[0].lower().replace("0x", "").strip("0") == "cc" or r[0].lower() == "cc":
            padding.append(a)
            continue
        if padding:
            # encountered non-cc after a padding run -> stop
            break
        if is_ret(r):
            end = a
            break
    if end is None:
        return None, None, padding
    body = [a for a in addrs if entry <= a <= end]
    return end, body, padding


def reachable_bytes(a):
    r = row(a)
    if not r:
        return None
    try:
        return bytes.fromhex(r[0])
    except ValueError:
        return None


def decode_e8(a):
    """Verify E8 encoding: mnemonic call, bare hex operand, bytes e8 + 8 hex chars."""
    r = row(a)
    if r is None or r[1] != "call":
        return None
    operand = r[2].strip().lower()
    if not re.fullmatch(r"0x[0-9a-f]+", operand):
        return None
    bs = r[0].strip().lower()
    if not (bs.startswith("e8") and len(bs) == 10):
        return None
    # x86 rel32 is little-endian; bytes field stores the raw encoded bytes.
    rel = int.from_bytes(bytes.fromhex(bs[2:]), "little", signed=True)
    target = (a + 5 + rel) & M32
    return target if target == int(operand, 16) else None


STACK_RE = re.compile(r"\b(?:esp|ebp)\b|\b(?:dword|word|byte)\s+ptr\s*\[[^]]*(?:esp|ebp)[^]]*\]", re.I)
DISP_RE = re.compile(r"\[[^]]*(?:esp|ebp)\s*([+\-])\s*(0x[0-9a-f]+|\d+)", re.I)


def first_stack_disp(body):
    for a in body:
        r = row(a)
        if r is None:
            continue
        ops = r[2].lower()
        if "esp" not in ops and "ebp" not in ops:
            continue
        m = DISP_RE.search(ops)
        if m:
            v = int(m.group(2), 0)
            if m.group(1) == "-":
                v = -v
            return a, ops, v
    return None, None, None


# ---- sections 2/3: per-target strict bodies, outbound calls, PE bytes ----
emit("=== SECTIONS 2/3: PER-TARGET BYTE + BODY PROFILE ===")
profiles = {}
for t in TARGETS:
    emit("")
    emit("--- TARGET %s ---" % hx(t))
    end, body, padding = strict_body(t)
    if end is None:
        emit("NO RET within 256 bytes; padding rows=%d; continue" % len(padding))
        profiles[t] = {"strict_end": None, "row_count": None, "outbound": set(), "first_disp": None, "arg_setup": None}
        continue
    span = end - t + 1
    emit("strict_end=%s row_count=%d byte_span=%d padding_rows_before_ret=%d" %
         (hx(end), len(body), span, len(padding)))
    emit("strict body rows (addr, bytes, mnemonic, operands):")
    for a in body:
        emit(rowstr(a))
    # outbound calls
    calls = []
    for a in body:
        tgt = decode_e8(a)
        if tgt is not None:
            calls.append((a, tgt))
    emit("outbound direct E8 call sites: %s" % ", ".join("%s->%s" % (hx(a), hx(b)) for a, b in calls) if calls else "outbound direct E8 call sites: none")
    oset = sorted(set(b for a, b in calls))
    emit("distinct outbound target set (%d): %s" % (len(oset), ",".join(hx(x) for x in oset) if oset else "-"))
    # first stack displacement in esp/ebp operands
    faddr, fops, fdisp = first_stack_disp(body)
    emit("first stack displacement: addr=%s operands=%s displacement=%s" %
         (hx(faddr) if faddr else "-", fops if fops else "-", hx(fdisp & M32) if fdisp is not None else "-"))
    # PE bytes
    off = t - 0x400000
    bts = pe_data[off:off + 32]
    emit("PE first 32 bytes at file offset %s: %s" % (hx(off), bts.hex()))
    emit("first 8 decoded TSV rows at entry:")
    for a in [x for x in addrs if t <= x < t + 0x100][:8]:
        emit(rowstr(a))
    profiles[t] = {"strict_end": end, "row_count": len(body), "outbound": set(oset),
                   "first_disp": fdisp, "first_disp_addr": faddr}

# ---- section 4: inbound call sites from the three MapSeedClass bodies ----
emit("")
emit("=== SECTION 4: INBOUND CALL SITES FROM MAPSEEDCLASS BODIES ===")
seed_rows = []
for lo, hi in SEED_BODIES:
    # Seed body ranges are given by prior rounds; use them directly rather
    # than the 256-byte ret heuristic (these bodies span ~600+ bytes).
    body = [a for a in addrs if lo <= a <= hi]
    seed_rows.extend(body)
seed_rows.sort()
emit("seed body rows total: %d" % len(seed_rows))
for t in TARGETS:
    emit("")
    emit("--- INBOUND TO %s ---" % hx(t))
    hits = [a for a in seed_rows if decode_e8(a) == t]
    emit("verified inbound E8 sites: %s" % (",".join(hx(a) for a in hits) if hits else "none"))
    if not hits:
        profiles[t]["arg_setup"] = None
        continue
    if len(hits) > 1:
        emit("NOTE: more than one inbound site for this target; listing all")
    argsets = []
    for site in hits:
        idx = seed_rows.index(site)
        prev = [a for a in seed_rows[max(0, idx - 8):idx]]
        emit("eight rows before call site %s:" % hx(site))
        setup = []
        for a in prev:
            emit(rowstr(a))
            r = row(a)
            if r is None:
                continue
            ops = r[2].lower()
            if "[" in ops and "]" in ops:
                m = re.search(r"\[[^\]]*(?:esp|ebp)\s*([+\-])\s*(0x[0-9a-f]+|\d+)[^\]]*\]", ops)
                if m:
                    val = int(m.group(2), 0)
                    if m.group(1) == "-":
                        val = -val
                    off = hx(val & M32)
                    for reg in ("ecx", "edx", "eax"):
                        if re.search(r"\b" + reg + r"\b", ops):
                            setup.append((reg, off, "reg_load", a))
                    if "push" in r[1]:
                        setup.append(("push", off, "stack_push", a))
        emit("stack offsets loaded into arg registers/pushed: %s" %
             (", ".join("%s=%s@%s" % (r, o, hx(a)) for r, o, k, a in setup) if setup else "-"))
        argsets.append(tuple((r, o, k) for r, o, k, a in setup))
    profiles[t]["arg_setup"] = tuple(argsets)

# ---- section 6: controls ----
emit("")
emit("=== SECTION 6: CONTROLS ===")
controls = []
r526420 = row(0x526420)
pe526420 = pe_data[0x526420 - 0x400000:0x526420 - 0x400000 + 4].hex()
c1 = (r526420 is not None and r526420[0].lower() == "83ec14" and
      r526420[1] == "sub" and pe526420.startswith("83ec148b"))
controls.append(("POS-A", c1,
                 "TSV row 0x526420 bytes 83ec14 mnemonic sub; PE bytes start 83ec148b",
                 "TSV=%s PE=%s" % (rowstr(0x526420), pe526420)))
pe734e60 = pe_data[0x734E60 - 0x400000:0x734E60 - 0x400000 + 8].hex()
c2 = pe734e60.startswith("53568bf28bd985f6")
controls.append(("POS-B", c2, "PE bytes 0x734e60 start 53568bf28bd985f6", pe734e60))
synth_rel = 1
synth_target = (0x500000 + 5 + synth_rel) & M32
c3 = synth_target == 0x500006
controls.append(("POS-C", c3, "synthetic E8 at 0x500000 rel 01000000 -> 0x500006", hx(synth_target)))
fake = 0x5C10D0 + 1
fake_row = row(fake)
c4 = fake_row is None or not is_ret(fake_row)
controls.append(("NEG-A", c4, "fake 0x5c10d0+1=0x5c10d1 has no exact ret row",
                 rowstr(fake) if fake_row else "no exact row"))
fake2 = 0x526421
fake2_row = row(fake2)
c5 = fake2_row is None
controls.append(("NEG-B", c5, "fake 0x526421 has no exact row",
                 rowstr(fake2) if fake2_row else "no exact row"))
for name, ok, desc, detail in controls:
    emit("%s %s | %s | detail=%s" % (name, "PASS" if ok else "FAIL", desc, detail))
emit("controls passed: %d/%d" % (sum(1 for _, ok, _, _ in controls if ok), len(controls)))
emit("")

# ---- section 7: hashes, file hygiene, verdict ----
emit("=== SECTION 7: HASHES + VERDICT ===")
emit("script sha256: %s" % sha(__file__))
emit("TSV sha256: %s (expected %s) match=%s" % (sha(TSV), EXP_TSV, sha(TSV) == EXP_TSV))
emit("PE sha256: %s (expected %s) match=%s" % (sha(PE), EXP_PE, sha(PE) == EXP_PE))
emit("symbols sha256: %s (expected %s) match=%s" % (sha(SYM), EXP_SYM, sha(SYM) == EXP_SYM))
txt = "\n".join(lines) + "\n"
emit("report CR bytes: %d" % txt.count("\r"))
emit("report backtick bytes: %d" % txt.count(chr(96)))

# verdict: H1 if at least two targets differ on any dimension
def sig(t):
    p = profiles[t]
    return (p["row_count"], tuple(sorted(p["outbound"])), p["first_disp"], p["arg_setup"])

def arg_flag(t):
    p = profiles[t]
    if not p["arg_setup"]:
        return "absent"
    return "present" if any(any(s for s in site) for site in p["arg_setup"]) else "none"

sigs = {t: sig(t) for t in TARGETS}
distinct = len(set(sigs.values()))
dims = {
    "row_count": len(set(sigs[t][0] for t in TARGETS)),
    "outbound_set": len(set(sigs[t][1] for t in TARGETS)),
    "first_disp": len(set(sigs[t][2] for t in TARGETS)),
    "arg_setup": len(set(sigs[t][3] for t in TARGETS)),
}
emit("distinct full signatures: %d of 6" % distinct)
for k, v in dims.items():
    emit("distinct values for %s: %d" % (k, v))
for t in TARGETS:
    p = profiles[t]
    emit("target %s signature: rows=%s outbound=%s first_disp=%s arg_setup=%s" % (
        hx(t), p["row_count"],
        ",".join(hx(x) for x in sorted(p["outbound"])) if p["outbound"] else "-",
        hx(p["first_disp"] & M32) if p["first_disp"] is not None else "-",
        arg_flag(t)))
verdict = "H1" if distinct >= 2 else "H2"
emit("VERDICT: %s" % verdict)
emit("SCOPE NOTE: static TSV/PE/symbol evidence only; no runtime values, dynamic dispatch, object identity beyond RTTI names, or field semantics claimed.")

txt = "\n".join(lines) + "\n"
assert "\r" not in txt and chr(96) not in txt, "hygiene failure"
os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write(txt)

# short verdict markdown, no CR, no backticks
s = []
s.append("# R323N Card A Summary")
s.append("")
s.append("Task: R323N CARD A - byte and call-site profile of six one-body-only MapSeedClass direct callees")
s.append("")
s.append("Verdict: %s" % verdict)
s.append("")
s.append("Distinct full signatures: %d of 6; distinct row_count=%d outbound_set=%d first_disp=%d arg_setup=%d" %
         (distinct, dims["row_count"], dims["outbound_set"], dims["first_disp"], dims["arg_setup"]))
s.append("")
s.append("Targets:")
for t in TARGETS:
    p = profiles[t]
    s.append("- %s rows=%s end=%s outbound=%s first_disp=%s arg_setup=%s vfunc=%s" % (
        hx(t), p["row_count"], hx(p["strict_end"]) if p["strict_end"] else "-",
        ",".join(hx(x) for x in sorted(p["outbound"])) if p["outbound"] else "-",
        hx(p["first_disp"] & M32) if p["first_disp"] is not None else "-",
        arg_flag(t),
        ",".join(vfunc_index.get(t, [])[:5]) if vfunc_index.get(t) else "no"))
s.append("")
s.append("Controls: %d/%d PASS" % (sum(1 for _, ok, _, _ in controls if ok), len(controls)))
s.append("Corpus hashes asserted: TSV=%s PE=%s SYM=%s" %
         (sha(TSV) == EXP_TSV, sha(PE) == EXP_PE, sha(SYM) == EXP_SYM))
s.append("")
s.append("Evidence: %s" % RESULT)
s.append("")
s.append("Static evidence only; no runtime values, dynamic dispatch, object identity beyond RTTI names, or field semantics claimed.")
summary = "\n".join(s) + "\n"
assert "\r" not in summary and chr(96) not in summary, "summary hygiene failure"
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write(summary)

# stdout: condensed reproducible report (full detail in result.txt)
print("TASK=R323N_CARD_A")
print("RESULT=%s" % RESULT)
print("SUMMARY=%s" % SUMMARY)
print("TSV_ROWS=%d MALFORMED=%d" % (len(ROWS), len(bad)))
print("CORPUS_HASHES TSV=%s PE=%s SYM=%s" % (sha(TSV) == EXP_TSV, sha(PE) == EXP_PE, sha(SYM) == EXP_SYM))
for t in TARGETS:
    p = profiles[t]
    print("TARGET=%s rows=%s end=%s outbound=%s first_disp=%s inbound=%s vfunc=%s" % (
        hx(t), p["row_count"], hx(p["strict_end"]) if p["strict_end"] else "-",
        ",".join(hx(x) for x in sorted(p["outbound"])) if p["outbound"] else "-",
        hx(p["first_disp"] & M32) if p["first_disp"] is not None else "-",
        arg_flag(t),
        ",".join(vfunc_index.get(t, [])[:5]) if vfunc_index.get(t) else "no"))
print("DISTINCT_SIGNATURES=%d/6 dims=%s" % (distinct, dims))
print("CONTROLS=%d/%d PASS" % (sum(1 for _, ok, _, _ in controls if ok), len(controls)))
for name, ok, desc, detail in controls:
    print("CONTROL %s %s %s" % (name, "PASS" if ok else "FAIL", detail))
print("SHA256 script=%s TSV=%s PE=%s SYM=%s" % (sha(__file__), sha(TSV), sha(PE), sha(SYM)))
print("HYGIENE result_cr=%d result_backticks=%d summary_cr=%d summary_backticks=%d" % (
    txt.count("\r"), txt.count(chr(96)), summary.count("\r"), summary.count(chr(96))))
print("VERDICT=%s" % verdict)
