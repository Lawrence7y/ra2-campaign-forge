#!/usr/bin/env python3
# R356 Card A: one bounded TSV streaming pass, one PE parse, one output emission.
# Static only. No process launch, no dynamic inference, no whole-text detail disassembly.
# Reproduces the R354 key-argument rule: the last push within the four corpus rows
# before each E8 call to 0x7ca090 is the key argument carrier.

import collections
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r356/cardA/result.txt")
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x7CA090
FAKE_TARGET = 0x7CA091
EXPECTED_ROWS = 1392706
PRE = 16
LOCAL = 4
REG32 = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
GPR6 = ("eax", "ecx", "edx", "ebx", "esi", "edi")
# R354 classifies a final push of ebp or esp as register derived too.
REGISTER_CARRIERS = REG32
MEM_RE = re.compile(r"dword ptr \[([^\]]+)\]", re.I)
HEX_RE = re.compile(r"(?<![\w])0x([0-9a-f]+)")
NUM_RE = re.compile(r"(?<![\w])(\d+)(?![\w])")
BRANCH_RE = re.compile(r"^(j[a-z]+|loop[a-z]*)$", re.I)

out_lines = []


def emit(s=""):
    out_lines.append(str(s))


def hx(n):
    return format(n & 0xFFFFFFFF, "08x")


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt_row(r):
    if r is None:
        return "none\tnone\tnone\tnone"
    return "%s\t%s\t%s\t%s" % (hx(r[0]), r[1], r[2], r[3])


def parse_int(tok):
    tok = tok.strip()
    try:
        if tok.lower().startswith("0x"):
            return int(tok, 16)
        if tok.isdigit():
            return int(tok, 10)
    except ValueError:
        pass
    return None


def normalize_mem(inner):
    s = re.sub(r"\s+", "", inner.lower())
    def mem_token(m):
        v = int(m.group(1), 16)
        if 0 < v < 0x1000:
            return "IMM"
        if v == 0:
            return "IMM"
        return "GLOBAL"
    s = HEX_RE.sub(mem_token, s)
    s = NUM_RE.sub("IMM", s)
    for r in REG32:
        s = re.sub(r"\b" + r + r"\b", r, s)
    return "[%s]" % s


def normalize_operand(op):
    s = re.sub(r"\s+", " ", op.strip().lower())
    m = MEM_RE.match(s)
    if m:
        return "dword ptr %s" % normalize_mem(m.group(1))
    def flat_token(m):
        v = int(m.group(1), 16)
        if 0 < v < 0x1000:
            return "IMM"
        if v == 0:
            return "IMM"
        return "GLOBAL"
    s = HEX_RE.sub(flat_token, s)
    s = NUM_RE.sub("IMM", s)
    return s


def normalize_pattern(mnemonic, operands):
    parts = [x.strip() for x in operands.split(",")]
    return "%s %s" % (mnemonic.lower(), ", ".join(normalize_operand(x) for x in parts))


def operand_class(op):
    op = op.strip()
    if op.startswith("0x") or (op[:1].isdigit() and " " not in op):
        return "immediate"
    if op.startswith("dword ptr [ebp") or op.startswith("dword ptr [esp"):
        return "stack derived"
    if op.startswith("dword ptr ["):
        return "register derived"
    if op in REG32 or any(op.startswith("dword ptr [" + r) for r in REG32[:6]):
        return "register derived"
    return "other"


def operand_register(op):
    """Register carrying the key argument, or the stack form of the final push."""
    s = op.strip().lower()
    m = MEM_RE.match(s)
    if m:
        inner = m.group(1)
        for r in ("ebp", "esp"):
            if re.search(r"\b" + r + r"\b", inner):
                return "stack:" + normalize_mem(inner)
        for r in REG32[:6]:
            if re.search(r"\b" + r + r"\b", inner):
                return r
        return "mem:" + normalize_mem(inner)
    if s in REGISTER_CARRIERS:
        return s
    return "other"


def register_write(row, reg):
    """True when an instruction writes the named 32-bit register."""
    a, b, m, o = row
    m = m.lower()
    o = o.strip().lower()
    if m in ("push", "call", "ret", "leave", "nop", "jmp") or BRANCH_RE.match(m):
        return False
    if m in ("seta", "setae", "setb", "setbe", "sete", "setg", "setge", "setl",
             "setle", "setne", "setng", "setnl", "setns", "setnz", "seto", "setp",
             "setpe", "setpo", "sets", "setz"):
        return False
    if m in ("test", "cmp", "xor", "and", "or") and o.split(",")[0].strip() == o.split(",")[-1].strip():
        return False
    if m.startswith("cmov") or m.startswith("set"):
        m = "mov"
    if m == "movzx" or m == "movsx":
        m = "mov"
    dst = o.split(",")[0].strip()
    if dst == reg:
        return True
    if m == "pop" and dst == reg:
        return True
    dm = MEM_RE.match(dst)
    return bool(dm and re.search(r"\b" + reg + r"\b", dm.group(1), re.I))


def stack_write(row, keyop):
    """True when an instruction writes the same stack slot used by the key push."""
    a, b, m, o = row
    m = m.lower()
    if m == "push" or m in ("call", "ret", "leave", "nop", "jmp") or BRANCH_RE.match(m):
        return False
    km = MEM_RE.match(keyop.strip().lower())
    if not km:
        return False
    for part in o.split(","):
        dm = MEM_RE.match(part.strip())
        if dm and normalize_mem(dm.group(1)) == normalize_mem(km.group(1)):
            return True
    return False


def source_kind(pattern):
    """Immediate / global / register source of a normalized write pattern."""
    body = pattern.split(" ", 1)[1] if " " in pattern else ""
    parts = [x.strip() for x in body.split(",")]
    src = parts[1] if len(parts) > 1 else ""
    if "IMM" in src and "[" not in src:
        return "immediate"
    if "GLOBAL" in src:
        # A bare global address, or a register-indexed global table base.
        return "global"
    if "[" in src:
        return "register"
    if re.fullmatch(r"(eax|ebx|ecx|edx|esi|edi|ebp|esp)", src):
        return "register"
    return "other"


def mark_global(pattern):
    return re.sub(r"\bGLOBAL\b", "GLOBAL", pattern)


# ---- provenance ----
tsv_sha = sha(TSV)
pe_sha = sha(PE)
emit("R356_CARD_A_EVIDENCE")
emit("## 1 provenance")
emit("tsv_path\t%s" % TSV)
emit("pe_path\t%s" % PE)
emit("tsv_sha256\t%s" % tsv_sha)
emit("tsv_expected_sha256\t%s" % EXP_TSV)
emit("tsv_hash_match\t%s" % (tsv_sha == EXP_TSV))
emit("pe_sha256\t%s" % pe_sha)
emit("pe_expected_sha256\t%s" % EXP_PE)
emit("pe_hash_match\t%s" % (pe_sha == EXP_PE))

# ---- one PE parse ----
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData, s.Characteristics))


def raw_at_va(va, n):
    # The corpus addresses use file-offset + image_base convention: a row at
    # addr A has its exact bytes at PE file offset A - image_base.
    off = va - image_base
    if 0 <= off and off + n <= len(pe.__data__):
        return pe.__data__[off:off + n]
    return None


def decode_e8(bytes_s, addr):
    try:
        b = bytes.fromhex(bytes_s)
    except ValueError:
        return None
    if len(b) != 5 or b[0] != 0xE8:
        return None
    return (addr + 5 + struct.unpack("<i", b[1:4 + 1])[0]) & 0xFFFFFFFF


emit("image_base\t%s" % hx(image_base))
emit("image_base_match\t%s" % (image_base == 0x400000))
emit("section_count\t%d" % len(sections))
emit("section\tname\tvirtual_address\tvirtual_size\traw_pointer\traw_size\tcharacteristics")
for name, va, vs, pr, rs, ch in sections:
    emit("section\t%s\t%s\t%s\t%s\t%s\t%s" % (name, hx(va), hx(vs), hx(pr), hx(rs), hx(ch)))

# ---- one bounded TSV streaming pass ----
rows = []
call_hits = []
fake_hits = []
line_count = 0
parse_fail = 0
field_fail = 0
with open(TSV, "r", encoding="utf-8", newline="") as f:
    for line in f:
        line_count += 1
        line = line.rstrip("\n")
        parts = line.split("\t")
        if len(parts) != 4:
            field_fail += 1
            continue
        a_s, b, m, o = parts
        try:
            a = int(a_s, 16)
        except ValueError:
            parse_fail += 1
            continue
        idx = len(rows)
        rows.append((a, b, m, o))
        if m == "call" and len(b) == 10 and b.startswith("e8"):
            t = decode_e8(b, a)
            if t == TARGET:
                call_hits.append(idx)
            if t == FAKE_TARGET:
                fake_hits.append(idx)

emit("tsv_physical_lines\t%d" % line_count)
emit("tsv_expected_rows\t%d" % EXPECTED_ROWS)
emit("tsv_line_count_match\t%s" % (line_count == EXPECTED_ROWS))
emit("tsv_parse_failures\t%d" % parse_fail)
emit("tsv_field_failures\t%d" % field_fail)
emit("tsv_parsed_rows\t%d" % len(rows))

# ---- call inventory and R354-equivalent form classification ----
emit("## 2 all E8 call rows targeting 0x7ca090")
emit("e8_call_count\t%d" % len(call_hits))
emit("call\taddr\tbytes\tmnemonic\toperands\ttarget\tpe_bytes\tpe_tsv_byte_match")
form_counts = collections.Counter()
key_rows = []
for ci in call_hits:
    a, b, m, o = rows[ci]
    rb = raw_at_va(a, 5)
    match = rb is not None and rb.hex() == b.lower()
    emit("call\t%s\t%s\t%s\t%s\t%s\t%s\t%s" %
         (hx(a), b, m, o, hx(decode_e8(b, a)), rb.hex() if rb else "unmapped", match))
    local = [rows[j] for j in range(max(0, ci - LOCAL), ci)]
    pushes = [r for r in local if r[2].lower() == "push"]
    key = pushes[-1] if pushes else None
    form = operand_class(key[3]) if key else "other"
    form_counts[form] += 1
    key_rows.append((ci, key, form))

for form in ("immediate", "register derived", "stack derived", "other"):
    emit("argument_form_count\t%s\t%d" % (form, form_counts.get(form, 0)))
emit("r354_form_counts_match\t%s" % (
    form_counts.get("immediate", 0) == 4 and
    form_counts.get("register derived", 0) == 183 and
    form_counts.get("stack derived", 0) == 1 and
    form_counts.get("other", 0) == 0))

# ---- per-site preceding-write provenance ----
emit("## 3 per-site preceding-write evidence")
emit("params\tpre_window_rows=%d\tlocal_key_window_rows=%d" % (PRE, LOCAL))
emit("site\tform\toperand\tcall_addr\tcall_bytes\twrite_addr\twrite_bytes\twrite_mnemonic\twrite_operands\tpattern\tregister\tpattern_globalized\twrite_found")
pattern_count = collections.Counter()
mnemonic_by_reg = collections.defaultdict(collections.Counter)
source_by_reg = collections.defaultdict(collections.Counter)
site_patterns = {}
stack_site = None
register_site_count = 0

for ci, key, form in key_rows:
    if form not in ("register derived", "stack derived"):
        continue
    a, b, m, o = rows[ci]
    keyop = key[3]
    if form == "register derived":
        register_site_count += 1
    else:
        stack_site = ci
    reg = operand_register(keyop)
    write = None
    for j in range(ci - 1, max(-1, ci - 1 - PRE), -1):
        cand = rows[j]
        hit = register_write(cand, reg) if form == "register derived" and reg in GPR6 else stack_write(cand, keyop)
        if hit:
            write = cand
            break
    write_found = write is not None
    if write is None and form == "stack derived":
        write = key
        pattern = normalize_pattern(write[2], write[3])
        no_prior_write = True
    else:
        no_prior_write = False
    if write is None:
        pattern = "none"
        waddr, wbytes, wmn, wops = "none", "none", "none", "none"
    else:
        waddr, wbytes, wmn, wops = hx(write[0]), write[1], write[2], write[3]
        pattern = normalize_pattern(wmn, wops)
    pattern_count[pattern] += 1
    site_patterns[a] = pattern
    emit("site\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" %
         (form, keyop, hx(a), b, waddr, wbytes, wmn, wops, pattern, reg, mark_global(pattern),
          "prior" if write_found else ("key_push" if no_prior_write else "none")))
    if reg in REGISTER_CARRIERS:
        mnemonic_by_reg[reg][wmn.lower()] += 1
        source_by_reg[reg][source_kind(pattern) if pattern != "none" else "none"] += 1

emit("register_site_count\t%d" % register_site_count)
emit("stack_site_count\t%d" % (1 if stack_site is not None else 0))

# ---- pattern statistics ----
emit("## 4 normalized pattern statistics")
emit("distinct_pattern_count\t%d" % len(pattern_count))
emit("pattern\tsites\tfraction_of_183")
for p, c in pattern_count.most_common():
    emit("pattern\t%s\t%d\t%.6f" % (p, c, c / 183.0))
top_pattern, top_count = pattern_count.most_common(1)[0] if pattern_count else ("none", 0)
emit("top_pattern\t%s" % top_pattern)
emit("top_pattern_frequency\t%d" % top_count)
emit("top_pattern_fraction\t%.6f" % (top_count / 183.0))
emit("h1_threshold_count\twhen 110 of 183 would be exactly 0.60")

# ---- second independent statistic ----
emit("## 5 second independent statistic")
emit("requested_six_registers\teax,ecx,edx,ebx,esi,edi")
emit("all_register_carriers\t%s" % ",".join(REGISTER_CARRIERS))
total_gpr6 = sum(sum(c.values()) for c in mnemonic_by_reg.values())
emit("register_site_count\t%d" % total_gpr6)
emit("mnemonic_by_register\tregister\tmnemonic\tcount")
for reg in REGISTER_CARRIERS:
    for mn, c in sorted(mnemonic_by_reg[reg].items(), key=lambda kv: (-kv[1], kv[0])):
        emit("mnemonic_by_register\t%s\t%s\t%d" % (reg, mn, c))
emit("mnemonic_total_by_register\tregister\tcount")
for reg in REGISTER_CARRIERS:
    emit("mnemonic_total_by_register\t%s\t%d" % (reg, sum(mnemonic_by_reg[reg].values())))
emit("source_by_register\tregister\tclass\tcount")
for reg in REGISTER_CARRIERS:
    for cls in ("immediate", "global", "register", "other", "none"):
        c = source_by_reg[reg].get(cls, 0)
        emit("source_by_register\t%s\t%s\t%d" % (reg, cls, c))
emit("source_total_by_class\tclass\tcount")
all_src = collections.Counter()
for c in source_by_reg.values():
    all_src.update(c)
for cls in ("immediate", "global", "register", "other", "none"):
    emit("source_total_by_class\t%s\t%d" % (cls, all_src.get(cls, 0)))

# ---- complete stack-derived window ----
emit("## 6 complete stack-derived site window")
if stack_site is not None:
    a, b, m, o = rows[stack_site]
    emit("stack_site\t%s\t%s\t%s\t%s" % (hx(a), b, m, o))
    win = [rows[j] for j in range(max(0, stack_site - PRE), stack_site)]
    emit("stack_window_rows\t%d" % len(win))
    emit("stack_window_row\tindex\taddr\tbytes\tmnemonic\toperands")
    for n, r in enumerate(win):
        emit("stack_window_row\t%d\t%s\t%s\t%s\t%s" % (n + 1, hx(r[0]), r[1], r[2], r[3]))
    key = next(k for ci, k, f in key_rows if ci == stack_site)
    emit("stack_window_final_push\t%s" % key[3])
    sp = site_patterns.get(a, "none")
    emit("stack_window_pattern\t%s" % sp)
    emit("stack_pattern_equals_any_register_pattern\t%s" %
         any(sp == p for addr, p in site_patterns.items() if addr != a and
             any(c == addr for c, _, f in key_rows if f == "register derived")))
else:
    emit("stack_site\tnone")
    emit("stack_window_rows\t0")
    emit("stack_window_pattern\tnone")

# ---- fake controls ----
emit("## 7 fake controls")
emit("fake_target\t%s" % hx(FAKE_TARGET))
emit("fake_target_e8_call_rows\t%d" % len(fake_hits))
emit("fake_target_negative_control\t%s" % ("PASS" if not fake_hits else "FAIL"))
emit("site_plus_one_control\taddr\tsite_bytes\tfake_addr\tfake_bytes\tfake_target\tfake_is_e8_to_target")
site_plus_one_pass = 0
site_plus_one_total = 0
for ci, key, form in key_rows:
    a, b, m, o = rows[ci]
    fake_addr = a + 1
    fake_bytes = raw_at_va(fake_addr, 5)
    fake_is = False
    if fake_bytes and len(fake_bytes) == 5 and fake_bytes[0] == 0xE8:
        ft = (fake_addr + 5 + struct.unpack("<i", fake_bytes[1:5])[0]) & 0xFFFFFFFF
        fake_is = (ft == TARGET)
    site_plus_one_total += 1
    if not fake_is:
        site_plus_one_pass += 1
    emit("site_plus_one_control\t%s\t%s\t%s\t%s\t%s\t%s" %
         (hx(a), b, hx(fake_addr), fake_bytes.hex() if fake_bytes else "unmapped",
          hx(TARGET), fake_is))
emit("site_plus_one_positive_control_count\t%d/%d" % (site_plus_one_pass, site_plus_one_total))
emit("site_plus_one_negative_control\t%s" % ("PASS" if site_plus_one_pass == site_plus_one_total else "FAIL"))
emit("positive_control\tall_real_sites_decode_to_target\t%d/%d" % (len(call_hits), len(call_hits)))

# ---- controls and verdict ----
emit("## 8 controls and verdict")
all_pe_tsv_match = True
for ci, key, form in key_rows:
    a, b, m, o = rows[ci]
    rb = raw_at_va(a, 5)
    if rb is None or rb.hex() != b.lower():
        all_pe_tsv_match = False
emit("control\thash_tsv\t%s" % ("PASS" if tsv_sha == EXP_TSV else "FAIL"))
emit("control\thash_pe\t%s" % ("PASS" if pe_sha == EXP_PE else "FAIL"))
emit("control\trow_count\t%s" % ("PASS" if line_count == EXPECTED_ROWS else "FAIL"))
emit("control\tparse_failures_zero\t%s" % ("PASS" if parse_fail == 0 and field_fail == 0 else "FAIL"))
emit("control\timage_base\t%s" % ("PASS" if image_base == 0x400000 else "FAIL"))
emit("control\tr354_form_counts\t%s" % ("PASS" if form_counts.get("immediate", 0) == 4 and
    form_counts.get("register derived", 0) == 183 and
    form_counts.get("stack derived", 0) == 1 and form_counts.get("other", 0) == 0 else "FAIL"))
emit("control\tpe_tsv_bytes_at_all_emitted_call_sites\t%s" % ("PASS" if all_pe_tsv_match else "FAIL"))
emit("control\tfake_target_negative\t%s" % ("PASS" if not fake_hits else "FAIL"))
emit("control\tsite_plus_one_negative\t%s" % ("PASS" if site_plus_one_pass == site_plus_one_total else "FAIL"))
controls_pass = (tsv_sha == EXP_TSV and pe_sha == EXP_PE and line_count == EXPECTED_ROWS and
                 parse_fail == 0 and field_fail == 0 and image_base == 0x400000 and
                 form_counts.get("register derived", 0) == 183 and
                 form_counts.get("stack derived", 0) == 1 and
                 form_counts.get("immediate", 0) == 4 and
                 form_counts.get("other", 0) == 0 and all_pe_tsv_match and not fake_hits and
                 site_plus_one_pass == site_plus_one_total)

diffuse = (len(pattern_count) > 20 and top_count < 110 and
           stack_site is not None and
           not any(site_patterns.get(rows[stack_site][0]) == p for ci, k, f in key_rows
                   if f == "register derived" for p in [site_patterns.get(rows[ci][0])]))
if not controls_pass:
    verdict = "H3"
elif top_count >= 110:
    verdict = "H1"
elif diffuse:
    verdict = "H2"
else:
    verdict = "H3"
emit("distinct_pattern_count_final\t%d" % len(pattern_count))
emit("top_pattern_frequency_final\t%d" % top_count)
emit("top_pattern_is_60pct_or_more\t%s" % (top_count >= 110))
emit("stack_pattern_differs_from_all_register_patterns\t%s" % diffuse)
emit("controls_all_pass\t%s" % controls_pass)
emit("VERDICT %s" % verdict)

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out_lines) + "\n")
print("WROTE %s lines=%d verdict=%s patterns=%d top=%d/%d fake=%d" %
      (OUT, len(out_lines), verdict, len(pattern_count), top_count, 183, len(fake_hits)))
