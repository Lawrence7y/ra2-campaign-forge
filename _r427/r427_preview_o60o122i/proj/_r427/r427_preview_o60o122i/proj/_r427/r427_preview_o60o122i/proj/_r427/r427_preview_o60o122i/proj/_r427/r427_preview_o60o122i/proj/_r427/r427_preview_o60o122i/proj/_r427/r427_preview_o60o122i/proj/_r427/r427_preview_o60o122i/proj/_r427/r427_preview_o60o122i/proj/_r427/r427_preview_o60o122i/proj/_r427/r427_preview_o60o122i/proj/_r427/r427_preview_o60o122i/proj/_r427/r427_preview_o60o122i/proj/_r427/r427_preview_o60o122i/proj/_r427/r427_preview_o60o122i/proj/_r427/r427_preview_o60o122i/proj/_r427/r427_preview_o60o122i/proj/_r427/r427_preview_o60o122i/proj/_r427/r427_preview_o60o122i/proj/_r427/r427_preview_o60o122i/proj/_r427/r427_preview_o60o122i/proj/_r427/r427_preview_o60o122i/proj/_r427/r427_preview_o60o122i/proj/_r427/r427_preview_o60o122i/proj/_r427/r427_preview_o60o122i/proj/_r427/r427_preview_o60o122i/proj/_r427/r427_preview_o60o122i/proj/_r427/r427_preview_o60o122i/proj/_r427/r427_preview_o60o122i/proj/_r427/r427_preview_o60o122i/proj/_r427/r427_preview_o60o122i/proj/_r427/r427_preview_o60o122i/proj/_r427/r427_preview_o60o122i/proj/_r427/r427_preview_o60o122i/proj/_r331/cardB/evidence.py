#!/usr/bin/env python3
# R331-B evidence generator. One TSV streaming pass, one result.txt emit.
# No CR and no backtick characters are written to any output.

import hashlib
import re
import struct

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r331/cardB/result.txt"

CALLERS = {
    0x7dc703: {"owner": 0x7d4a10, "family": 1},
    0x7cd904: {"owner": 0x7d58f0, "family": 2},
}
EXACT = [0x7dc703, 0x7dc708, 0x7cd904, 0x7cd909, 0x7d4a10, 0x7d58f0]
FAKE = [0x7dc704, 0x7cd905, 0x0badf00d, 0xdeadbeef]
OWNERS = {
    0x7d4a10: (0x7d4a10, 0x7d4c00),
    0x7d58f0: (0x7d58f0, 0x7d5a40),
}
REG_RE = r"(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)"
WRITE_MNEMONICS = {
    "mov", "movzx", "movsx", "xchg", "add", "sub", "and", "or", "xor",
    "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol", "ror",
    "imul", "bts", "btr", "btc",
}


def is_ret(m):
    return m == "ret" or m.startswith("ret ")


def has_eax(op):
    return re.search(r"\b(eax|ax|ah|al)\b", op, re.I) is not None


def field50(op):
    return re.search(r"(?<![\w])0x50(?![\w])", op, re.I) is not None


def fmt(rec, label=""):
    lineno, addr, raw, mnem, operands = rec
    prefix = (label + " ") if label else ""
    return "%sline=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (
        prefix, lineno, addr, raw, mnem, operands if operands else "(empty)"
    )


def rec_of(p, lineno):
    return (lineno, p[0], p[1], p[2], p[3])


def classify_write(mnem, operands):
    m = mnem.lower()
    if m not in WRITE_MNEMONICS:
        return None
    dest = operands.split(",", 1)[0].strip()
    if "[" not in dest or "]" not in dest:
        return None
    inner = dest[dest.find("[") + 1:dest.rfind("]")]
    if "fs:" in inner.lower():
        return ("absolute-global", "fs-segment", dest)
    if re.match(r"^\s*0x[0-9a-f]+\s*$", inner, re.I):
        return ("absolute-global", "plain", dest)
    if re.search(REG_RE, inner, re.I):
        return ("reg-imm", "plain", dest)
    return ("other-memory", "plain", dest)


def field50_direction(rec):
    _lineno, _addr, _raw, mnem, operands = rec
    dest = operands.split(",", 1)[0].strip()
    m = mnem.lower()
    if m in WRITE_MNEMONICS and field50(dest):
        return "write"
    return "read"


def pe_header_and_hash():
    ph = hashlib.sha256()
    with open(PE, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            ph.update(chunk)
    with open(PE, "rb") as f:
        hdr = f.read(0x400)
    e = struct.unpack_from("<I", hdr, 0x3c)[0]
    nsec = struct.unpack_from("<H", hdr, e + 6)[0]
    optsz = struct.unpack_from("<H", hdr, e + 20)[0]
    magic = struct.unpack_from("<H", hdr, e + 24)[0]
    if magic == 0x10b:
        imagebase = struct.unpack_from("<I", hdr, e + 24 + 28)[0]
    elif magic == 0x20b:
        imagebase = struct.unpack_from("<Q", hdr, e + 24 + 24)[0]
    else:
        raise ValueError("unsupported PE magic %x" % magic)
    sec_off = e + 24 + optsz
    with open(PE, "rb") as f:
        f.seek(sec_off)
        secdata = f.read(40 * nsec)
    secs = []
    for i in range(nsec):
        o = 40 * i
        name = secdata[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vs, va, rs, pr = struct.unpack_from("<IIII", secdata, o + 8)
        secs.append((name, va, vs, rs, pr))
    return ph.hexdigest(), imagebase, secs, magic


def raw32_at(va, imagebase, secs):
    rva = va - imagebase
    for _name, sva, vs, rs, pr in secs:
        if sva <= rva < sva + max(vs, rs):
            off = pr + (rva - sva)
            with open(PE, "rb") as f:
                f.seek(off)
                d = f.read(4)
            if len(d) != 4:
                return (rva, off, "", "")
            return (rva, off, d.hex(), hex(struct.unpack("<I", d)[0]))
    return (rva, None, "", "")


# ------------------------- one streaming pass -------------------------
state = {}
for c in CALLERS:
    state[c] = {"pre": None, "post": None, "body": [], "collect": False}
rolling = []
last_ret = None
h = hashlib.sha256()
n = 0
exact_rows = {}
fake_rows = {}
owner_rows = {o: [] for o in OWNERS}
all_rows_for_positive = []

with open(TSV, "rb") as f:
    for raw in f:
        h.update(raw)
        n += 1
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        p = line.split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        rec = rec_of(p, n)
        if a in EXACT:
            exact_rows[a] = rec
        if a in FAKE:
            fake_rows[a] = rec
        for o, (lo, hi) in OWNERS.items():
            if lo <= a <= hi:
                owner_rows[o].append(rec)
        m = p[2]
        isret = is_ret(m)
        for c in CALLERS:
            s = state[c]
            if s["pre"] is None and a >= c:
                s["pre"] = last_ret
                s["body"] = list(rolling)
                s["collect"] = True
            if s["collect"]:
                if isret and a > c:
                    s["post"] = rec
                    s["collect"] = False
                elif not isret:
                    s["body"].append(rec)
        if isret:
            rolling = []
            last_ret = rec
        else:
            rolling.append(rec)

corpus_sha = h.hexdigest()
pe_sha, imagebase, secs, pe_magic = pe_header_and_hash()

# ------------------------- analysis -------------------------
out = []
A = out.append
A("R331-B EVIDENCE REPORT")
A("requested_harness_turns=80")
A("actual_harness_turns_reported_in=SUMMARY_B.md")
A("corpus_path=" + TSV)
A("corpus_sha256=" + corpus_sha)
A("corpus_row_count=" + str(n))
A("pe_path=" + PE)
A("pe_sha256=" + pe_sha)
A("pe_image_base=" + hex(imagebase))
A("pe_magic=" + hex(pe_magic))
A("")

A("SECTION_EXACT_TARGET_ROWS")
for a in EXACT:
    if a in exact_rows:
        A(fmt(exact_rows[a], "EXACT"))
    else:
        A("EXACT addr=%s MISSING" % hex(a))
A("")

A("SECTION_POSITIVE_CONTROLS")
for a in EXACT:
    A("POSCTRL exact row present " + hex(a) + " = " + str(a in exact_rows))
for o in OWNERS:
    hits = [r for r in owner_rows[o] if field50(r[4])]
    A("POSCTRL owner field-0x50 row count " + hex(o) + " = " + str(len(hits)))
    for r in hits[:8]:
        A(fmt(r, "POSCTRL_OWNER_0x50"))
for c in CALLERS:
    s = state[c]
    A("POSCTRL ret boundary rows for caller " + hex(c))
    if s["pre"]:
        A(fmt(s["pre"], "PRE_RET"))
    if s["post"]:
        A(fmt(s["post"], "POST_RET"))
A("")

A("SECTION_FAKE_ADDRESS_NEGATIVE_CONTROLS")
for a in FAKE:
    A("NEGCTRL fake addr=%s found=%s" % (hex(a), str(a in fake_rows)))
A("")

A("SECTION_B1_STRICT_RET_BOUNDED_OWNERS")
b1 = {}
for c in sorted(CALLERS):
    s = state[c]
    body = s["body"]
    idx = next(i for i, r in enumerate(body) if int(r[1], 16) == c)
    callrec = body[idx]
    first = body[0] if body else None
    last = body[-1] if body else None
    b1[c] = {"body": body, "idx": idx, "pre": s["pre"], "post": s["post"], "call": callrec}
    A("CALLER " + hex(c) + " family=" + str(CALLERS[c]["family"]) + " owner=" + hex(CALLERS[c]["owner"]))
    A(fmt(s["pre"], "PRECEDING_RET") if s["pre"] else "PRECEDING_RET MISSING")
    A(fmt(s["post"], "FOLLOWING_RET") if s["post"] else "FOLLOWING_RET MISSING")
    A(fmt(first, "FIRST_ROW_AFTER_PRECEDING_RET") if first else "FIRST_ROW_AFTER_PRECEDING_RET MISSING")
    A(fmt(last, "LAST_ROW_BEFORE_FOLLOWING_RET") if last else "LAST_ROW_BEFORE_FOLLOWING_RET MISSING")
    A("BODY_ROW_COUNT=" + str(len(body)))
A("")

A("SECTION_B2_FULL_DECODED_CALLER_BODIES")
for c in sorted(CALLERS):
    body = b1[c]["body"]
    A("CALLER " + hex(c) + " body_rows=" + str(len(body)) + " limit=160")
    if len(body) <= 160:
        A("TRUNCATION=NONE full body emitted")
    else:
        A("TRUNCATION=YES first 160 of %d rows emitted" % len(body))
    for r in body[:160]:
        A(fmt(r, "BODY"))
A("")

A("SECTION_B3_CALL_TO_NEXT_RET_OR_60")
for c in sorted(CALLERS):
    d = b1[c]
    body = d["body"]
    idx = d["idx"]
    A("CALLER " + hex(c))
    # preceding stack-argument setup: contiguous push rows immediately before call
    prep = []
    j = idx - 1
    while j >= 0 and body[j][3].lower() == "push" and len(prep) < 8:
        prep.append(body[j])
        j -= 1
    prep.reverse()
    for r in prep:
        A(fmt(r, "PRE_CALL_STACK_ARG_SETUP"))
    A("PRE_CALL_STACK_ARG_SETUP_COUNT=" + str(len(prep)))
    window = []
    for r in body[idx:]:
        window.append(r)
        if is_ret(r[3]) or len(window) >= 60:
            break
    for r in window:
        A(fmt(r, "CALL_WINDOW"))
    A("CALL_WINDOW_ROW_COUNT=" + str(len(window)))
    if len(window) >= 60 and not is_ret(window[-1][3]):
        A("CALL_WINDOW_TRUNCATION=YES 60-row cap reached before next ret")
    else:
        A("CALL_WINDOW_TRUNCATION=NO terminated by next ret")
    eaxall = [r for r in body if has_eax(r[4])]
    A("BODY_EAX_USE_COUNT=" + str(len(eaxall)))
    for r in eaxall:
        where = "BEFORE_CALL" if int(r[1], 16) < c else ("AT_CALL" if int(r[1], 16) == c else "AFTER_CALL")
        A(fmt(r, "BODY_EAX_USE_" + where))
    eaxwin = [r for r in window if has_eax(r[4])]
    A("CALL_WINDOW_EAX_USE_COUNT=" + str(len(eaxwin)))
    for r in eaxwin:
        A(fmt(r, "CALL_WINDOW_EAX_USE"))
A("")

A("SECTION_B4_FIELD_0x50_IN_CALLER_BODIES")
for c in sorted(CALLERS):
    body = b1[c]["body"]
    hits = [r for r in body if field50(r[4])]
    A("CALLER " + hex(c) + " field_0x50_count=" + str(len(hits)))
    for r in hits:
        A(fmt(r, "FIELD_0x50_" + field50_direction(r).upper()))
A("")

A("SECTION_B5_MEMORY_WRITES_IN_CALLER_BODIES")
for c in sorted(CALLERS):
    body = b1[c]["body"]
    regimm = []
    absolute = []
    other = []
    for r in body:
        cat = classify_write(r[3], r[4])
        if cat is None:
            continue
        if cat[0] == "reg-imm":
            regimm.append((r, cat))
        elif cat[0] == "absolute-global":
            absolute.append((r, cat))
        else:
            other.append((r, cat))
    A("CALLER " + hex(c) + " reg_imm_write_count=" + str(len(regimm)))
    for r, cat in regimm:
        A(fmt(r, "WRITE_REG_IMM_" + cat[1]))
    A("CALLER " + hex(c) + " absolute_global_write_count=" + str(len(absolute)))
    for r, cat in absolute:
        A(fmt(r, "WRITE_ABSOLUTE_GLOBAL_" + cat[1]))
    A("CALLER " + hex(c) + " other_memory_write_count=" + str(len(other)))
    for r, cat in other:
        A(fmt(r, "WRITE_OTHER_MEMORY_" + cat[1]))
A("")

A("SECTION_B6_CALLS_AFTER_OWNER_CALL")
for c in sorted(CALLERS):
    body = b1[c]["body"]
    idx = b1[c]["idx"]
    after = [r for r in body[idx + 1:] if r[3].lower() == "call"]
    A("CALLER " + hex(c) + " calls_after_owner_count=" + str(len(after)))
    for r in after:
        op = r[4].strip()
        if op.lower().startswith("0x"):
            kind = "DIRECT target=" + op
        elif "[" in op:
            kind = "INDIRECT pointer_operand=" + op
        else:
            kind = "OTHER operand=" + op
        A(fmt(r, "CALL_AFTER_" + kind))
A("")

A("SECTION_B7_PE_RAW32_ANCHORS")
anchor_addrs = [0x7dc703, 0x7dc708, 0x7cd904, 0x7cd909]
for c in sorted(CALLERS):
    anchor_addrs.append(int(b1[c]["pre"][1], 16))
    anchor_addrs.append(int(b1[c]["post"][1], 16))
for a in anchor_addrs:
    rva, off, raw, dword0 = raw32_at(a, imagebase, secs)
    A("ANCHOR addr=%s rva=%s file_offset=%s raw32=%s dword0=%s" % (
        hex(a), hex(rva), ("MISSING" if off is None else hex(off)), raw, dword0))
    tsvrec = None
    for rr in ([exact_rows.get(a)] + [r for r in b1[c]["body"] for c in []]):
        if rr is not None:
            tsvrec = rr
    if a in exact_rows:
        tsvrec = exact_rows[a]
    if tsvrec is not None:
        tsv4 = tsvrec[2][:8]
        A("ANCHOR_TSV_MATCH addr=%s tsv_first4=%s pe_raw32=%s match=%s" % (
            hex(a), tsv4, raw, str(tsv4.lower() == raw.lower())))
A("")

A("SECTION_B8_VERDICT")
sigs = {}
for c in sorted(CALLERS):
    d = b1[c]
    body = d["body"]
    idx = d["idx"]
    seq = []
    for r in body[idx + 1:]:
        if r[3].lower() != "pop":
            break
        seq.append((r[3].lower(), r[4].strip().lower()))
    eax_after = [r for r in body[idx + 1:] if has_eax(r[4])]
    f50 = [r for r in body if field50(r[4])]
    sigs[c] = (tuple(seq), len(eax_after), len(f50))
    A("CALLER " + hex(c) + " post_call_pop_signature=" + repr(seq) +
      " eax_uses_after=" + str(len(eax_after)) + " field_0x50_hits=" + str(len(f50)))
    for r in body[idx:idx + 3]:
        A(fmt(r, "VERDICT_ROW"))
if sigs[0x7dc703] == sigs[0x7cd904] and sigs[0x7dc703][0] == (("pop", "ecx"), ("pop", "ecx")):
    verdict = "H1 same immediate consumption pattern"
elif sigs[0x7dc703][0] != sigs[0x7cd904][0] or sigs[0x7dc703][1:] != sigs[0x7cd904][1:]:
    verdict = "H2 different immediate consumption pattern"
else:
    verdict = "H3 unsupported"
A("VERDICT=" + verdict)
A("VERDICT_NOTE=no inference about runtime object identity or constructor semantics")
A("")

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")
print("wrote", OUT, "lines", len(out))
