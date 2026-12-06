#!/usr/bin/env python3
"""R297AM Card B: one streaming TSV pass plus bounded PE seeks."""
import bisect
import hashlib
import os
import struct
from array import array

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r297am/cardB/result.txt")
IMAGE_BASE = 0x400000

VT = [0x7E195C, 0x7EDFAC, 0x7F108C]
GLOBALS = [0xB0CC1C, 0xB0CB78, 0xB0C1C0]
EXTRA = [0x6D1770, 0x6D0A20]
PLUS48 = [0x7E19A4, 0x7EDFF4, 0x7F10D4]
FAKE = [0x7E195D, 0x7EDFAD, 0x7F108D]
PE_WORDS = VT + EXTRA + PLUS48
CALLER_TOKENS = GLOBALS + VT


def hx(v):
    return "0x%x" % v


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def le32(b):
    return struct.unpack_from("<I", b, 0)[0]


def regname(rm):
    return ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"][rm]


def decode_c7(raw):
    """Manual decode of C7 /0 id (mov r/m32, imm32). Returns (base, disp, imm)."""
    if len(raw) < 6 or raw[0] != 0xC7:
        return None
    modrm = raw[1]
    mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
    if reg != 0:
        return None
    i = 2
    base, disp = None, 0
    if mod == 0 and rm == 5:
        base, disp, i = "absolute", le32(raw[2:6]), 6
    elif mod == 0 and rm == 4:
        sib = raw[2]
        sib_base = sib & 7
        if sib_base == 5:
            base, disp, i = "absolute-sib", le32(raw[3:7]), 7
        else:
            base, disp, i = regname(sib_base), 0, 3
    else:
        base = regname(rm)
        if mod == 1:
            disp = struct.unpack_from("<b", raw, 2)[0]
            i = 3
        elif mod == 2:
            disp = struct.unpack_from("<i", raw, 2)[0]
            i = 6
    if len(raw) < i + 4:
        return None
    imm = le32(raw[i:i + 4])
    return base, disp, imm, i + 4


tsv_sha = sha256(TSV)
pe_sha = sha256(PE)

lines = []
addrs = array("I")
blens = array("B")
ret_flags = bytearray()
branches = []          # (src, target, mnem, rawhex, operands)
token_rows = {hx(v): [] for v in VT}
fake_counts = {hx(v): 0 for v in FAKE}
all_token_counts = {hx(v): 0 for v in CALLER_TOKENS}

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for lineno, line in enumerate(f):
        text = line.rstrip("\n")
        cols = text.split("\t")
        if len(cols) < 4:
            continue
        try:
            addr = int(cols[0], 16)
        except ValueError:
            continue
        rawhex = cols[1]
        mnem = cols[2].lower()
        ops = cols[3]
        lines.append(text)
        addrs.append(addr)
        blens.append(len(rawhex) // 2)
        is_ret = mnem == "ret" or mnem.startswith("retn") or mnem.startswith("retf")
        ret_flags.append(1 if is_ret else 0)
        lowops = ops.lower()
        for k in all_token_counts:
            if k in lowops:
                all_token_counts[k] += 1
        for v in VT:
            k = hx(v)
            if k in lowops:
                token_rows[k].append((lineno, text, mnem, rawhex, ops))
        for v in FAKE:
            if hx(v) in lowops:
                fake_counts[hx(v)] += 1
        if mnem in ("call", "jmp") and len(rawhex) == 10 and rawhex[:2] in ("e8", "e9"):
            raw = bytes.fromhex(rawhex)
            rel = struct.unpack_from("<i", raw, 1)[0]
            branches.append((addr, (addr + 5 + rel) & 0xFFFFFFFF, mnem, rawhex, ops))

ret_idx = [i for i, flag in enumerate(ret_flags) if flag]


def body_of(idx):
    p = bisect.bisect_left(ret_idx, idx)
    start_i = 0 if p == 0 else ret_idx[p - 1] + 1
    end_i = ret_idx[p] if p < len(ret_idx) else len(lines) - 1
    return start_i, end_i


def body_span(idx):
    s, e = body_of(idx)
    start, end = addrs[s], addrs[e]
    nrows = e - s + 1
    nbytes = end + blens[e] - start
    return s, e, start, end, nrows, nbytes


out = []
A = out.append
A("R297AM CARD B EVIDENCE")
A("TSV %s rows %d sha256 %s" % (TSV, len(lines), tsv_sha))
A("PE %s sha256 %s image_base %s" % (PE, pe_sha, hx(IMAGE_BASE)))
A("")

A("SECTION 1 TARGET TOKEN ROWS AND IMMEDIATE DECODE")
for v in VT:
    k = hx(v)
    A("TOKEN %s rows %d" % (k, len(token_rows[k])))
    for idx, text, mnem, rawhex, ops in token_rows[k]:
        raw = bytes.fromhex(rawhex)
        dec = decode_c7(raw)
        store = mnem == "mov" and "dword ptr [" in ops.lower() and ops.lower().rstrip().endswith(", " + k)
        A("ROW %s" % text)
        A("  addr=%s mnem=%s class=%s raw=%s" % (hx(addrs[idx]), mnem, "STORE" if store else "OTHER", rawhex))
        if dec:
            base, disp, imm, used = dec
            A("  decode base=%s disp=%s imm=%s consumed=%d raw_len=%d" %
              (base, hx(disp & 0xFFFFFFFF), hx(imm), used, len(raw)))
            A("  operand_form=%s" % ops)
        else:
            A("  decode=not-c7-id")
    A("")

store_rows = []
for v in VT:
    for idx, text, mnem, rawhex, ops in token_rows[hx(v)]:
        if mnem == "mov" and "dword ptr [" in ops.lower():
            store_rows.append((idx, v))
store_rows.sort()
A("STORE_ROW_COUNT %d" % len(store_rows))

A("")
A("SECTION 2 RET-BOUNDED BODIES FOR STORE SITES")
body_starts = set()
for idx, v in store_rows:
    s, e, start, end, nrows, nbytes = body_span(idx)
    body_starts.add(start)
    A("STORE %s token=%s body_start=%s body_end=%s rows=%d inclusive_bytes=%d" %
      (hx(addrs[idx]), hx(v), hx(start), hx(end), nrows, nbytes))
    for j in range(s, min(e + 1, s + 40)):
        A("  BODY %s" % lines[j])
    if e + 1 - s > 40:
        A("  BODY_TRUNCATED omitted=%d" % (e + 1 - s - 40))
A("")

interest = set(body_starts) | {addrs[idx] for idx, _ in store_rows}
A("SECTION 3 EXACT DECODED E8/E9 IN-EDGES AND TOKEN ENDPOINT HITS")
A("DECODED_BRANCH_ROWS_TOTAL %d" % len(branches))
A("INTEREST_SITES %s" % " ".join(hx(x) for x in sorted(interest)))
for site in sorted(interest):
    edges = [b for b in branches if b[1] == site]
    A("SITE %s decoded_edges=%d" % (hx(site), len(edges)))
    for src, tgt, mnem, rawhex, ops in edges:
        A("  EDGE src=%s bytes=%s mnem=%s operands=%s target=%s" %
          (hx(src), rawhex, mnem, ops, hx(tgt)))
    hits = []
    for idx, text in enumerate(lines):
        if hx(site) in (text.split("\t")[2] + " " + text.split("\t")[3]).lower():
            hits.append((addrs[idx], text))
    A("  TOKEN_ENDPOINT_HITS %d" % len(hits))
    for a, text in hits[:20]:
        A("  TOKEN_HIT %s" % text)
    if len(hits) > 20:
        A("  TOKEN_HIT_TRUNCATED omitted=%d" % (len(hits) - 20))
    A("  NOTE token hits include data references and non-branch operands; decoded edges count only E8/E9 rel32 endpoints")

caller_srcs = sorted({b[0] for b in branches if b[1] in interest})
A("")
A("SECTION 4 EXACT CALLER SITES AND CONTAINING BODY TOKEN COUNTS")
A("CALLER_SITE_COUNT %d" % len(caller_srcs))
for src in caller_srcs:
    pos = bisect.bisect_left(addrs, src)
    if pos >= len(addrs) or addrs[pos] != src:
        A("CALLER %s not-found" % hx(src))
        continue
    s, e, start, end, nrows, nbytes = body_span(pos)
    counts = []
    exact = []
    for j in range(s, e + 1):
        ops = lines[j].split("\t")[3].lower()
        for t in CALLER_TOKENS:
            k = hx(t)
            if k in ops:
                counts.append((t, addrs[j], lines[j]))
    A("CALLER %s body_start=%s body_end=%s rows=%d inclusive_bytes=%d" %
      (hx(src), hx(start), hx(end), nrows, nbytes))
    for t in CALLER_TOKENS:
        n = sum(1 for tt, _, _ in counts if tt == t)
        A("  COUNT %s %d" % (hx(t), n))
    for t, a, text in counts:
        A("  REF %s %s" % (hx(t), text))
    A("")

A("SECTION 5 PE SECTION-AWARE RAW DWORD SCANS")
with open(PE, "rb") as f:
    f.seek(0x3C)
    pe_off = struct.unpack_from("<I", f.read(4), 0)[0]
    f.seek(pe_off)
    pe_hdr = f.read(24)
    nsec = struct.unpack_from("<H", pe_hdr, 6)[0]
    opt_size = struct.unpack_from("<H", pe_hdr, 20)[0]
    f.seek(pe_off + 24)
    opt_hdr = f.read(opt_size)
    sec_off = pe_off + 24 + opt_size
    f.seek(sec_off)
    sec_tbl = f.read(40 * nsec)
    total = {v: 0 for v in PE_WORDS}
    for i in range(nsec):
        o = 40 * i
        name = sec_tbl[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rsize, praw = struct.unpack_from("<IIII", sec_tbl, o + 8)
        f.seek(praw)
        chunk_size = 1 << 20
        carry = b""
        base_raw = praw
        found = {v: [] for v in PE_WORDS}
        while base_raw < praw + rsize:
            want = min(chunk_size, praw + rsize - base_raw)
            data = carry + f.read(want)
            for v in PE_WORDS:
                pat = struct.pack("<I", v)
                start = 0
                while True:
                    p = data.find(pat, start)
                    if p < 0:
                        break
                    raw_at = base_raw - len(carry) + p
                    off = raw_at - praw
                    if 0 <= off <= rsize - 4:
                        va = IMAGE_BASE + vaddr + off
                        found[v].append(va)
                        total[v] += 1
                    start = p + 1
            carry = data[-3:]
            base_raw += want
        A("SECTION %d %s VA=%s RS=%s PR=%s" % (i, name, hx(vaddr), hx(rsize), hx(praw)))
        for v in PE_WORDS:
            A("  DWORD %s count=%d vas=%s" %
              (hx(v), len(found[v]), " ".join(hx(x) for x in found[v][:64])))
    A("PE_TOTAL")
    for v in PE_WORDS:
        A("  TOTAL %s %d" % (hx(v), total[v]))
A("")

A("CONTROLS")
for v in FAKE:
    A("FAKE_TOKEN %s rows=%d" % (hx(v), fake_counts[hx(v)]))
A("TOKEN_COUNTS_ALL_TSV")
for t in CALLER_TOKENS:
    A("  COUNT %s %d" % (hx(t), all_token_counts[hx(t)]))

forms = []
for idx, v in store_rows:
    raw = bytes.fromhex(lines[idx].split("\t")[1])
    dec = decode_c7(raw)
    forms.append((v, dec[0], dec[1] if dec else None))
distinct_forms = sorted({(b, d & 0xFFFFFFFF if d is not None else None) for _, b, d in forms})
distinct_bodies = len({body_span(i)[2] for i, _ in store_rows})
A("")
A("STORES %d distinct_base_disp_forms=%d forms=%s distinct_body_starts=%d" %
  (len(store_rows), len(distinct_forms),
   " ".join("%s/%s" % (b, hx(d) if d is not None else "na") for b, d in distinct_forms),
   distinct_bodies))
A("VERDICT H2" if (len(distinct_forms) > 1 or distinct_bodies > 1) else "VERDICT H1")
A("VERDICT_BASIS different object bases or offsets, or disjoint ret-bounded bodies and decoded in-edges, imply several families")

stats = [
    "SOURCE_TSV_SHA256 " + tsv_sha,
    "SOURCE_PE_SHA256 " + pe_sha,
    "RESULT_ROW_COUNT_PLACEHOLDER",
    "RESULT_CR_COUNT 0",
    "RESULT_BACKTICK_COUNT 0",
]
row_count = len(out) + len(stats)
stats[2] = "RESULT_ROW_COUNT %d" % row_count
out.extend(stats)
text = "\n".join(out) + "\n"
assert "\r" not in text and chr(96) not in text
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
print("wrote", OUT, "lines", len(out), "bytes", len(text.encode("utf-8")))
print("store_rows", len(store_rows), "distinct_forms", len(distinct_forms),
      "distinct_bodies", distinct_bodies)
print("fake_counts", fake_counts)
print("sha", tsv_sha, pe_sha)
