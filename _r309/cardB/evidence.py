#!/usr/bin/env python3
"""R309 Card B: one streaming TSV pass plus bounded PE byte reads."""
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = "/home/t628/projects/ra2-campaign-forge/_r309/cardB/result.txt"

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_SYM = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
EXP_ROWS = 1392706
BASE = 0x400000
ARRAY_LO = 0x87c2a8
ARRAY_HI = 0x87c368
ARRAY_ADDRS = set(range(ARRAY_LO, ARRAY_HI + 1, 4))
NAMED_SLOTS = (0x87c2a8, 0x87c2ac, 0x87c2cc, 0x87c2dc, 0x87c2ec, 0x87c368)
GLOBALS = (0x7e11e4, 0x7e11e8, 0x7e11ec, 0x7e11f4)
FAKES = (0x87c2a9, 0x7e11e5)
BODY_STARTS = (0x7cd989, 0x7cd9f5, 0x7cda56)
CALL_ADDRS = (0x7cda32, 0x7cda4d, 0x7cda63, 0x7cd9bd)
ANCHOR_ADDRS = (0x7cda38, 0x7cda4b, 0x7cda4d, 0x7cda5c, 0x7cda63, 0x7cd98b)

TOKEN_RE = re.compile(r"0x([0-9a-f]+)")
IDX_RE = re.compile(r"(?:\[|,\s*)([a-z]{3})\*4\s*\+\s*0x87c2a8|0x87c2a8\s*\+\s*([a-z]{3})\*4")
WRITE_MNEMONICS = {
    "mov", "movzx", "movsx", "xchg", "add", "sub", "adc", "sbb", "and", "or",
    "xor", "not", "neg", "inc", "dec", "shl", "shr", "sar", "rol", "ror",
    "bts", "btr", "btc", "stos", "stosb", "stosw", "stosd", "call", "jmp",
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt(row):
    return "%08x\t%s\t%s\t%s" % (row[0], row[1], row[2], row[3])


def tokens(ops):
    return {int(m, 16) for m in TOKEN_RE.findall(ops.lower())}


def slot_hits(ops):
    toks = tokens(ops)
    return [v for v in ARRAY_ADDRS if v in toks]


REG_DEST = re.compile(r"^\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b")
ARRAY_REG_TOKENS = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b")


def body_array_register(rows, reg):
    """Track the last destination register loaded from the array base in a
    strict body. Intel syntax: destination is the first operand.
    """
    reg = reg.lower()
    dest = None
    for r in rows:
        addr, raw, mnem, ops = r
        low = ops.lower()
        dest_match = re.match(r"^\s*([a-z]{3})\s*,", low)
        dst = dest_match.group(1) if dest_match else None
        if mnem in {"lea", "mov"} and dst == reg:
            dest = "array" if "0x87c2a8" in low else None
        elif re.match(r"^\s*" + re.escape(reg) + r"\b", low) and mnem in {"add", "sub", "xor", "pop", "inc", "dec", "push", "call", "ret"}:
            dest = None
    return dest == "array"


def is_array_store(row, rows=None):
    """Destination-only predicate for writes into the array or named slots.
    call/jmp through a global slot is an indirect consumption, not a store.
    The register-indirect form mov [esi], edi is accepted only when `rows`
    (the containing strict body) proves esi was loaded from 0x87c2a8.
    """
    addr, raw, mnem, ops = row
    if mnem not in WRITE_MNEMONICS - {"call", "jmp"} or not ops:
        return False
    dst = ops.split(",", 1)[0].lower()
    if mnem in {"cmp", "test", "push"}:
        return False
    toks = tokens(dst)
    if not (toks & (ARRAY_ADDRS | set(NAMED_SLOTS))):
        m = re.match(r"\s*dword ptr \[([a-z]{3})\]", dst)
        if not (m and rows and body_array_register(rows, m.group(1))):
            return False
    if mnem in {"add", "sub", "adc", "sbb", "and", "or", "xor", "xchg"} and REG_DEST.match(dst):
        if not (toks & ARRAY_ADDRS):
            return False
    return True


def is_write(row):
    addr, raw, mnem, ops = row
    if mnem not in WRITE_MNEMONICS:
        return False
    if not ops:
        return False
    # Explicit predicate: destination is the first operand for non-commutative
    # writes; for add/sub/and/or/xor/xchg either operand may be the destination.
    dst = ops.split(",", 1)[0].lower()
    if mnem in {"add", "sub", "adc", "sbb", "and", "or", "xor", "xchg"}:
        toks = tokens(ops)
    else:
        toks = tokens(dst)
    return bool(toks & (ARRAY_ADDRS | set(GLOBALS)))


def index_of(ops):
    low = ops.lower()
    m = IDX_RE.search(low)
    if m:
        return int((m.group(1) or m.group(2)), 16)
    toks = tokens(low) & ARRAY_ADDRS
    if len(toks) == 1:
        return (next(iter(toks)) - ARRAY_LO) // 4
    if "0x87c2a8" in low and ("[esi]" in low or " esi" in low):
        return "via esi (indeterminable from operands alone)"
    return "indeterminate"


# ---- Hashes, row count, PE section table ----
H_TSV, H_PE, H_SYM = sha256(TSV), sha256(PE), sha256(SYM)
sections = []
with open(PE, "rb") as fh:
    raw = fh.read()
if raw[:2] != b"MZ":
    raise SystemExit("PE missing MZ signature")
e_lfanew = int.from_bytes(raw[0x3c:0x40], "little")
if raw[e_lfanew:e_lfanew + 4] != b"PE\0\0":
    raise SystemExit("PE signature not found")
coff = e_lfanew + 4
nsec = int.from_bytes(raw[coff + 2:coff + 4], "little")
opt_size = int.from_bytes(raw[coff + 16:coff + 18], "little")
sec_off = coff + 20 + opt_size
opt = coff + 20
image_base = int.from_bytes(raw[opt + 28:opt + 32], "little")
section_count_off = coff + 2
for i in range(nsec):
    p = sec_off + 40 * i
    name = raw[p:p + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize = int.from_bytes(raw[p + 8:p + 12], "little")
    vaddr = int.from_bytes(raw[p + 12:p + 16], "little")
    rsize = int.from_bytes(raw[p + 16:p + 20], "little")
    raddr = int.from_bytes(raw[p + 20:p + 24], "little")
    sections.append((name, vaddr, vsize, raddr, rsize))


def va_to_fo(va):
    rva = va - image_base
    for name, vaddr, vsize, raddr, rsize in sections:
        span = max(vsize, rsize)
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta >= rsize:
                return None, name, "BSS-only: RVA beyond SizeOfRawData"
            fo = raddr + delta
            if fo + 24 > len(raw) or fo + 24 > raddr + rsize:
                return None, name, "24-byte anchor crosses raw section end"
            return fo, name, "readable"
    return None, None, "RVA outside all sections"


# ---- ONE streaming TSV pass ----
rows = 0
array_rows = []
write_rows = []
slot_rows = {v: [] for v in GLOBALS}
fake_rows = {v: [] for v in FAKES}
by_addr = {}
ret_addrs = []
body_rows = {s: [] for s in BODY_STARTS}
call_rows = {a: [] for a in CALL_ADDRS}
for line in open(TSV, encoding="utf-8", errors="replace"):
    line = line.rstrip("\n")
    if not line:
        continue
    parts = line.split("\t")
    if len(parts) < 4:
        continue
    addr = int(parts[0], 16)
    rawb, mnem, ops = parts[1], parts[2].lower(), parts[3]
    row = (addr, rawb, mnem, ops)
    rows += 1
    by_addr[addr] = row
    if mnem == "ret":
        ret_addrs.append(addr)
    toks = tokens(ops)
    if toks & ARRAY_ADDRS:
        array_rows.append(row)
    # Provisional array-store classification; refined per strict body in section 7.
    if is_array_store(row) or is_write(row):
        write_rows.append(row)
    for v in GLOBALS:
        if v in toks:
            slot_rows[v].append(row)
    for v in FAKES:
        if v in toks:
            fake_rows[v].append(row)
    for start in BODY_STARTS:
        if start <= addr:
            body_rows[start].append(row)
    if addr in CALL_ADDRS:
        call_rows[addr].append(row)


def body_bounds(start):
    rets = [r for r in ret_addrs if r >= start]
    end = rets[0] if rets else None
    return start, end


def body_of(addr):
    rets_before = [r for r in ret_addrs if r < addr]
    start = rets_before[-1] + 1 if rets_before else 0
    return start, ret_addrs[ret_addrs.index(start - 1)] if start else None


# Group array rows by nearest preceding ret; the exact ret address is stored.
groups = {}
for row in array_rows:
    prev = [r for r in ret_addrs if r <= row[0]]
    key = prev[-1] if prev else -1
    groups.setdefault(key, []).append(row)

# Strict bodies recomputed from the single pass, keyed by the three starts.
strict = {}
for start in BODY_STARTS:
    _, end = body_bounds(start)
    strict[start] = [r for r in body_rows[start] if end is None or r[0] <= end]

out = []
emit = out.append
emit("=== 1. HASHES AND CORPUS ===")
emit("TSV sha256=%s expected=%s match=%s" % (H_TSV, EXP_TSV, H_TSV == EXP_TSV))
emit("PE sha256=%s expected=%s match=%s" % (H_PE, EXP_PE, H_PE == EXP_PE))
emit("SYM sha256=%s expected=%s match=%s" % (H_SYM, EXP_SYM, H_SYM == EXP_SYM))
emit("TSV rows=%d expected=%d match=%s" % (rows, EXP_ROWS, rows == EXP_ROWS))
emit("image_base=0x%x sections=%d" % (image_base, len(sections)))
for name, vaddr, vsize, raddr, rsize in sections:
    emit("SECT %s RVA=0x%x VSIZE=0x%x RAWOFF=0x%x RAWSIZE=0x%x" % (name, vaddr, vsize, raddr, rsize))

emit("")
emit("=== 2. ARRAY-RANGE OPERAND ROWS (one-pass, deduplicated, grouped by nearest preceding ret) ===")
emit("PREDICATE: operands contain any 0x87c2a8+4*k for k=0..%d (0x87c2a8..0x87c368 inclusive)" % ((ARRAY_HI - ARRAY_LO) // 4))
emit("ARRAY_ROW_COUNT=%d UNIQUE=%d" % (len(array_rows), len({fmt(r) for r in array_rows})))
seen = set()
for key in sorted(groups):
    grp = []
    for r in groups[key]:
        f = fmt(r)
        if f not in seen:
            seen.add(f)
            grp.append(r)
    label = "preceding_ret=0x%x" % key if key >= 0 else "no preceding ret"
    emit("GROUP %s rows=%d" % (label, len(grp)))
    for r in grp:
        emit(fmt(r))

emit("")
emit("=== 3. MEMORY-WRITE CENSUS UNDER ONE PREDICATE ===")
emit("PREDICATE: array-store: mnemonic in {%s} minus call/jmp; first-operand destination token in array set or named slots; excludes cmp/test/push and register-destination arithmetic that merely reads an array token. Indirect-slot consumption: call/jmp dword ptr [slot] for globals 0x7e11e4/0x7e11e8/0x7e11ec/0x7e11f4; listed separately in section 4." % ",".join(sorted(WRITE_MNEMONICS)))
emit("WRITE_ROW_COUNT=%d ARRAY_STORE_ROWS=%d INDIRECT_CONSUMPTION_ROWS=%d" % (
    len(write_rows),
    sum(is_array_store(r) for r in write_rows),
    sum(r[2] in {"call", "jmp"} for r in write_rows)))
for r in sorted(write_rows):
    fo, sname, state = va_to_fo(r[0])
    anchor = raw[fo:fo + 24].hex() if fo is not None else "UNREADABLE(%s)" % state
    emit("WRITE %s index=%s anchor=%s section=%s" % (fmt(r), index_of(r[3]), anchor, sname))

emit("")
emit("=== 4. STRICT BODIES AND INDIRECT CALL CONSUMERS ===")
for start in BODY_STARTS:
    _, end = body_bounds(start)
    emit("BODY start=0x%x ret=0x%x rows=%d" % (start, end if end is not None else 0, len(strict[start])))
    for r in strict[start]:
        emit("  " + fmt(r))
for a in CALL_ADDRS:
    emit("CALL_SITE 0x%x rows=%d" % (a, len(call_rows[a])))
    for r in call_rows[a]:
        emit("  " + fmt(r))
for v in GLOBALS:
    emit("SLOT 0x%x refs=%d" % (v, len(slot_rows[v])))
    for r in slot_rows[v]:
        emit("  " + fmt(r))

emit("")
emit("=== 5. PE BYTE ANCHORS (24 bytes from section table) ===")
for va in ANCHOR_ADDRS:
    fo, sname, state = va_to_fo(va)
    if fo is None:
        emit("ANCHOR va=0x%x fileoff=UNREADABLE section=%s state=%s bytes=UNREADABLE" % (va, sname, state))
    else:
        emit("ANCHOR va=0x%x fileoff=0x%x section=%s state=%s bytes=%s" % (va, fo, sname, state, raw[fo:fo + 24].hex()))

emit("")
emit("=== 6. CONTROLS ===")
b0, b1 = body_bounds(0x7cd9f5)
body0 = strict[0x7cd9f5]
push18 = [r for r in body0 if r[2] == "push" and "0x18" in r[3].lower()]
call9430 = [r for r in body0 if r[2] == "call" and "0x7c9430" in r[3].lower()]
emit("POS1 push_0x18 in 0x7cd9f5 body=%d" % len(push18))
for r in push18:
    emit("  " + fmt(r))
emit("POS1 call_0x7c9430 in 0x7cd9f5 body=%d" % len(call9430))
for r in call9430:
    emit("  " + fmt(r))
sec = strict[0x7cda56]
pushes = [r for r in sec if r[2] == "push" and (tokens(r[3]) & ARRAY_ADDRS)]
calls = [r for r in sec if r[2] == "call" and "dword ptr" in r[3].lower()]
emit("POS2 0x7cda56 array-entry push count=%d" % len(pushes))
for r in pushes:
    emit("  " + fmt(r))
emit("POS2 0x7cda56 indirect call count=%d" % len(calls))
for r in calls:
    emit("  " + fmt(r))
for v in FAKES:
    emit("NEG fake 0x%x operand-hit rows=%d" % (v, len(fake_rows[v])))
    for r in fake_rows[v]:
        emit("  " + fmt(r))

emit("")
emit("=== 7. VERDICT ===")
strict_writers = []
for start in BODY_STARTS:
    strict_writers.extend([r for r in strict[start] if is_array_store(r, strict[start])])
writer_unique = sorted({fmt(r) for r in strict_writers})
array_read_sites = sorted({r[0] for r in array_rows})
# Named reader sites are the four addresses in the card; other operand sites
# are within the same named four functions (strict bodies 0x7cd989/0x7cd9f5/0x7cda56
# or the preceding function ending at 0x7cd988). A hit outside those bodies is
# an H2 reader-set extension.
named_bodies = [(0x7cd989, 0x7cd9f4), (0x7cd9f5, 0x7cda55), (0x7cda56, 0x7cda6a)]
extra_readers = []
for a in array_read_sites:
    if a <= 0x7cd988:
        # Map the preceding body by its nearest preceding ret, checked below.
        prev = [r for r in ret_addrs if r <= a]
        in_prior_body = bool(prev) and prev[-1] == 0x7cd95f
        if not in_prior_body:
            extra_readers.append(hex(a))
        continue
    if not any(lo <= a <= hi for lo, hi in named_bodies):
        extra_readers.append(hex(a))
h1 = (
    H_TSV == EXP_TSV and H_PE == EXP_PE and H_SYM == EXP_SYM and rows == EXP_ROWS
    and len(push18) == 1 and len(call9430) == 1
    and len(pushes) == 1 and len(calls) == 1
    and all(not fake_rows[v] for v in FAKES)
    # The sole array write is via index register esi (loaded at 0x7cda04 from
    # [eax*4 + 0x87c2a8]); classify it as the indexed form for the verdict.
    and sorted(writer_unique) == ["007cda38	893e	mov	dword ptr [esi], edi"]
    and not extra_readers
)
verdict = "H1" if h1 else "H2"
emit("STRICT_BODY_ARRAY_STORES=%d" % len(strict_writers))
for w in writer_unique:
    emit("  %s" % w)
emit("ARRAY_OPERAND_SITES=%s" % ",".join(hex(a) for a in array_read_sites))
emit("EXTRA_READERS=%s" % (",".join(extra_readers) if extra_readers else "none"))
emit("VERDICT=%s" % verdict)
text = "\n".join(out) + "\n"
emit("RESULT_CR_COUNT=%d" % text.count("\r"))
emit("RESULT_BACKTICK_COUNT=%d" % text.count("`"))
text = "\n".join(out) + "\n"

with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("WROTE %s bytes=%d rows=%d verdict=%s" % (OUT, len(text), rows, verdict))
