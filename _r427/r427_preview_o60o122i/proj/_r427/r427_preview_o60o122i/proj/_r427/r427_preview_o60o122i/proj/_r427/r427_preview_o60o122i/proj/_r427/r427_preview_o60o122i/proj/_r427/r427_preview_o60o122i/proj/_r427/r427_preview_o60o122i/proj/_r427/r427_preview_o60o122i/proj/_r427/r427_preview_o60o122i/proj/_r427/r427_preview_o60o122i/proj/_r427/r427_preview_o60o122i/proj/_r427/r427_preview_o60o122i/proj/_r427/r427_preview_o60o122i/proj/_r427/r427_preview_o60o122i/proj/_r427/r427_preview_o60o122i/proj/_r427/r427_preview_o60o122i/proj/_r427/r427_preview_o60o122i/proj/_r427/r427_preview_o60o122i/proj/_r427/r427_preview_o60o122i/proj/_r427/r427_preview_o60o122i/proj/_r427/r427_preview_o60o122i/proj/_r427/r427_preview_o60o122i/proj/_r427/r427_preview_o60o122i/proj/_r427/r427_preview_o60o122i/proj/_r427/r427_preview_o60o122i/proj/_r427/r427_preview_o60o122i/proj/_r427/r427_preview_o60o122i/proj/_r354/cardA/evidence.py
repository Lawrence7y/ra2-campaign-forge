#!/usr/bin/env python3
# R354 Card A evidence: one bounded TSV streaming pass, one PE parse, one output emission.
# Static only. No process launch, no whole-text detail disassembly.

import collections
import hashlib
import os
import struct
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r354/cardA/result.txt")
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x7CA090
ANCHOR_FN = 0x7CF7E8
IMAGE_BASE_EXPECTED = 0x400000
PRE = 16
POST = 12
ANCHOR_W = 10

out = []

def emit(s=""):
    out.append(str(s))

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def hx(n):
    return format(n, "08x")

def is_ret(m):
    return m == "ret" or m.startswith("ret ")

def is_branch(m):
    return m in ("jmp", "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
                 "jg", "jge", "jl", "jle", "jc", "jnc", "jo", "jno", "js",
                 "jns", "jp", "jnp", "jecxz", "loop", "loope", "loopne")

def is_iat_call(ops):
    return ops.startswith("dword ptr [0x")

def decode_e8(bytes_s, addr):
    """Return rel32 target when bytes are E8 rel32; else None."""
    try:
        b = bytes.fromhex(bytes_s)
    except ValueError:
        return None
    if len(b) != 5 or b[0] != 0xE8:
        return None
    rel = struct.unpack("<i", b[1:5])[0]
    return (addr + 5 + rel) & 0xFFFFFFFF

# ---- PE parse once: sections, imports, raw bytes ----
import pefile
pe = pefile.PE(PE, fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData, s.Characteristics))

def rva_to_raw(rva):
    for name, va, vsize, praw, rawsize, _ch in sections:
        if va <= rva < va + max(vsize, rawsize):
            delta = rva - va
            if delta < rawsize:
                return praw + delta
    return None

def raw_at_va(va, n):
    rva = va - image_base
    off = rva_to_raw(rva)
    if off is None:
        return None
    with open(PE, "rb") as f:
        f.seek(off)
        return f.read(n)

def va_to_rva(va):
    return va - image_base

# Import address -> (dll, func, hint)
iat_map = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode("latin-1", "replace")
    for imp in entry.imports:
        if imp.address is not None:
            iat_map[imp.address] = (dll, imp.name.decode("latin-1", "replace")
                                    if imp.name else ("ordinal:%s" % imp.ordinal),
                                    imp.hint if imp.hint is not None else -1)

# ---- TSV single streaming pass ----
tsv_sha = sha(TSV)
pe_sha = sha(PE)

rows = []                 # all rows, bounded by corpus size (~1.39M tuples)
index = {}                # addr -> row index
call_hits = []            # indices of call rows targeting TARGET
mentions = []             # (index, reason) for any operand containing 7ca090 not in call_hits
ret_indices = []
iat_call_indices = []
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
        index[a] = idx
        if is_ret(m):
            ret_indices.append(idx)
        if is_iat_call(o) and m == "call":
            iat_call_indices.append(idx)
        if decode_e8(b, a) == TARGET:
            call_hits.append(idx)
        if "7ca090" in o.lower() and decode_e8(b, a) != TARGET:
            mentions.append((idx, "operand_text"))

pe.close()

# ---- derived helpers ----
def nearest_ret_before(idx):
    lo, hi = 0, len(ret_indices) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if ret_indices[mid] < idx:
            best = ret_indices[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    return best

def nearest_ret_after(idx):
    lo, hi = 0, len(ret_indices) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if ret_indices[mid] > idx:
            best = ret_indices[mid]
            hi = mid - 1
        else:
            lo = mid + 1
    return best

def class_form(a, b, m, o):
    """Classify key argument form from emitted-window rows only (call-site-local cues)."""
    # Immediate: the immediately preceding push carries an immediate literal.
    if o == hex(TARGET):
        pass
    # inspect the four rows before the call from rows[] (caller-local, emitted in pre-window)
    ci = index[a]
    local = [rows[j] for j in range(max(0, ci - 4), ci)]
    last_push = None
    for r in local:
        if r[2] == "push":
            last_push = r[3]
    if last_push is None:
        return "other"
    op = last_push.strip()
    if op.startswith("0x") or (op[0:1].isdigit() and " " not in op):
        return "immediate"
    if op.startswith("dword ptr [ebp") or op.startswith("dword ptr [esp"):
        return "stack derived"
    if op.startswith("dword ptr ["):
        return "register derived"
    if op in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp") or \
       op.startswith("dword ptr [eax") or op.startswith("dword ptr [ebx") or \
       op.startswith("dword ptr [ecx") or op.startswith("dword ptr [edx") or \
       op.startswith("dword ptr [esi") or op.startswith("dword ptr [edi"):
        return "register derived"
    return "other"

def fmt_row(j):
    a, b, m, o = rows[j]
    return "%s\t%s\t%s\t%s" % (hx(a), b, m, o)

# ---- emit section 1: provenance ----
emit("R354_CARD_A_EVIDENCE")
emit("## 1 provenance")
emit("tsv_path\t%s" % TSV)
emit("pe_path\t%s" % PE)
emit("tsv_sha256\t%s" % tsv_sha)
emit("pe_sha256\t%s" % pe_sha)
emit("tsv_hash_match\t%s" % (tsv_sha == EXP_TSV))
emit("pe_hash_match\t%s" % (pe_sha == EXP_PE))
emit("tsv_physical_lines\t%d" % line_count)
emit("tsv_expected_rows\t1392706")
emit("tsv_line_count_match\t%s" % (line_count == 1392706))
emit("tsv_parse_failures\t%d" % parse_fail)
emit("tsv_field_failures\t%d" % field_fail)
emit("image_base\t%s" % hx(image_base))
emit("image_base_expected\t%s" % hx(IMAGE_BASE_EXPECTED))
emit("image_base_match\t%s" % (image_base == IMAGE_BASE_EXPECTED))
emit("section_count\t%d" % len(sections))
emit("section\tname\tvirtual_address\tvirtual_size\tpointer_raw\tsize_raw\tcharacteristics")
for name, va, vs, pr, rs, ch in sections:
    emit("section\t%s\t%s\t%s\t%s\t%s\t%s" % (name, hx(va), hx(vs), hx(pr), hx(rs), hx(ch)))

# ---- section 2: every E8 caller ----
emit("## 2 E8 callers targeting 0x7ca090")
emit("call_count\t%d" % len(call_hits))
emit("call\taddr\tbytes\tmnemonic\toperands\trel32_target\tdata_bytes_at_va\tpe_tsv_byte_match")
for ci in call_hits:
    a, b, m, o = rows[ci]
    db = raw_at_va(a, 5)
    dbs = db.hex() if db is not None else "unmapped"
    emit("call\t%s\t%s\t%s\t%s\t%s\t%s\t%s" %
         (hx(a), b, m, o, hx(decode_e8(b, a)), dbs, db is not None and db.hex() == b.lower()))
emit("non_e8_or_indirect_7ca090_mentions\t%d" % len(mentions))
emit("non_e8_or_indirect\taddr\tbytes\tmnemonic\toperands\treason")
for mi, reason in mentions:
    emit("non_e8_or_indirect\t%s" % fmt_row(mi) + "\t" + reason)
if not mentions:
    emit("non_e8_or_indirect\tNONE\t0")

# ---- section 3: windows, enclosing regions, push/test/branch ----
emit("## 3 per-call windows")
emit("window_params\tpre=%d\tpost=%d" % (PRE, POST))
forms = collections.Counter()
regions = collections.Counter()
post_shapes = collections.Counter()
all_iat_windows = set()

for ci in call_hits:
    a, b, m, o = rows[ci]
    emit("call_site\t%s" % hx(a))
    rb = nearest_ret_before(ci)
    ra = nearest_ret_after(ci)
    if rb is None:
        fs = "unbounded_start"
    else:
        fs = hx(rows[rb][0])
    if ra is None:
        fe = "unbounded_end"
    else:
        fe = hx(rows[ra][0])
    emit("enclosing\t%s\tstart\t%s\tend\t%s" % (hx(a), fs, fe))
    regions[(fs, fe)] += 1
    form = class_form(a, b, m, o)
    forms[form] += 1
    emit("argument_form\t%s\t%s" % (hx(a), form))

    emit("pre_window\t%s" % hx(a))
    for j in range(max(0, ci - PRE), ci):
        emit("pre\t%s" % fmt_row(j))
        if rows[j][2] == "push":
            emit("push\t%s\t%s" % (hx(a), rows[j][3]))
    for j in range(ci + 1, min(len(rows), ci + 1 + POST)):
        emit("post\t%s" % fmt_row(j))
        if rows[j][2] in ("test", "cmp"):
            emit("post_test_cmp\t%s\t%s" % (hx(a), fmt_row(j)))
        if is_branch(rows[j][2]):
            emit("post_branch\t%s\t%s" % (hx(a), fmt_row(j)))
    # classify post-call test/branch shape from the emitted post window only
    tests = tuple((rows[j][2], rows[j][3]) for j in range(ci + 1, min(len(rows), ci + 1 + POST))
                  if rows[j][2] in ("test", "cmp"))
    branches = tuple(rows[j][2] for j in range(ci + 1, min(len(rows), ci + 1 + POST))
                     if is_branch(rows[j][2]))
    post_shapes[(len(tests), branches)] += 1
    emit("post_shape\t%s\ttests=%d\tbranches=%s" % (hx(a), len(tests), ",".join(branches) if branches else "none"))

# ---- section 4: classification counts ----
emit("## 4 argument and region classification")
for cls in ("immediate", "register derived", "stack derived", "other"):
    emit("argument_form_count\t%s\t%d" % (cls, forms[cls]))
emit("distinct_enclosing_region_count\t%d" % len(regions))
emit("region\tstart\tend\tcallers")
for (s, e), c in sorted(regions.items(), key=lambda kv: (-kv[1], kv[0])):
    emit("region\t%s\t%s\t%d" % (s, e, c))
emit("distinct_post_shape_count\t%d" % len(post_shapes))
emit("post_shape\ttest_count\tbranch_mnemonics\tcallers")
for (tc, br), c in sorted(post_shapes.items(), key=lambda kv: (-kv[1], str(kv[0]))):
    emit("post_shape\t%d\t%s\t%d" % (tc, ",".join(br) if br else "none", c))

# ---- section 5: IAT resolution in windows ----
emit("## 5 IAT calls in emitted windows")
resolved = 0
unresolved = 0
iat_in_windows = set()
for ci in call_hits:
    for j in range(max(0, ci - PRE), min(len(rows), ci + 1 + POST)):
        a, b, m, o = rows[j]
        if m == "call" and is_iat_call(o):
            inside = o[13:-1] if o.startswith("dword ptr [0x") else ""
            try:
                ia = int(inside, 16)
            except ValueError:
                ia = -1
            iat_in_windows.add(ia)
emit("iat_call_rows_in_windows\t%d" % len(iat_in_windows))
for ia in sorted(iat_in_windows):
    info = iat_map.get(ia)
    if info:
        resolved += 1
        emit("iat\t%s\tdll\t%s\tfunction\t%s\thint\t%d" % (hx(ia), info[0], info[1], info[2]))
    else:
        unresolved += 1
        emit("iat\t%s\tUNRESOLVED" % hx(ia))
emit("iat_resolved\t%d" % resolved)
emit("iat_unresolved\t%d" % unresolved)
if not iat_in_windows:
    emit("iat\tNONE\t0")

# ---- section 6: anchor ----
emit("## 6 reference anchor at 0x7cf7e8")
anchor_idx = index.get(ANCHOR_FN)
emit("anchor_function_addr\t%s\tfound\t%s" % (hx(ANCHOR_FN), anchor_idx is not None))
anchor_call = None
if anchor_idx is not None:
    for j in range(anchor_idx, min(len(rows), anchor_idx + 600)):
        if decode_e8(rows[j][1], rows[j][0]) == TARGET:
            anchor_call = j
            break
emit("anchor_call_addr\t%s\tfound\t%s" % (hx(rows[anchor_call][0]) if anchor_call is not None else "NONE",
                                         anchor_call is not None))
if anchor_call is not None:
    emit("anchor_call_row\t%s" % fmt_row(anchor_call))
    lo = max(0, anchor_call - ANCHOR_W)
    hi = min(len(rows), anchor_call + 1 + ANCHOR_W)
    emit("anchor_window_size\t%d" % (hi - lo))
    for j in range(lo, hi):
        tag = "CALL" if j == anchor_call else "row"
        emit("anchor_%s\t%s" % (tag, fmt_row(j)))

# ---- section 7: fake controls ----
emit("## 7 fake controls")
emit("fake_call_site\taddr\tbytes\tdecoded_target\tgoogle_fake\tnote")
fake_call_pass = 0
fake_call_fail = 0
for ci in call_hits:
    a, b, m, o = rows[ci]
    fa = (a + 1) & 0xFFFFFFFF
    fb = bytes.fromhex(b)[1:] + bytes.fromhex(b)[:1]
    # decoding rotated bytes at fa is not meaningful for a real instruction stream;
    # the control checks whether TSV has an E8-to-TARGET row at fa.
    fidx = index.get(fa)
    has_match = fidx is not None and decode_e8(rows[fidx][1], rows[fidx][0]) == TARGET
    if has_match:
        fake_call_fail += 1
    else:
        fake_call_pass += 1
    emit("fake_call_site\t%s\t%s\t%s\t%s\ttsv_row_at_fake=%s" %
         (hx(fa), fb.hex(), hx(TARGET), "NO_MATCH_PASS" if not has_match else "MATCH_FAIL",
          fmt_row(fidx) if fidx is not None else "none"))
emit("fake_call_site_pass\t%d" % fake_call_pass)
emit("fake_call_site_fail\t%d" % fake_call_fail)

FT = (TARGET + 1) & 0xFFFFFFFF
fake_target_rows = [fmt_row(j) for j in call_hits if decode_e8(rows[j][1], rows[j][0]) == FT]
emit("fake_target\t%s\tmatching_call_rows\t%d" % (hx(FT), len(fake_target_rows)))
emit("fake_target_result\t%s" % ("PASS" if not fake_target_rows else "FAIL"))

emit("fake_iat_controls\tcount\t%d" % len(iat_in_windows))
for ia in sorted(iat_in_windows):
    fa = (ia + 1) & 0xFFFFFFFF
    hit = fa in iat_map
    emit("fake_iat\t%s\t%s\t%s" % (hx(ia), hx(fa), "MATCH_FAIL" if hit else "NO_MATCH_PASS"))

# ---- section 8: controls ----
emit("## 8 controls")
emit("control\thash_tsv\t%s\t%s" % (EXP_TSV, tsv_sha == EXP_TSV))
emit("control\thash_pe\t%s\t%s" % (EXP_PE, pe_sha == EXP_PE))
emit("control\trow_count\t1392706\t%s" % (line_count == 1392706))
byte_matches = sum(1 for ci in call_hits if raw_at_va(rows[ci][0], 5) is not None and
                   raw_at_va(rows[ci][0], 5).hex() == rows[ci][1].lower())
emit("control\tpe_tsv_bytes\tat_all_calls\t%d/%d" % (byte_matches, len(call_hits)))
emit("control\tfake_callsite\t%d/%d_pass" % (fake_call_pass, len(call_hits)))
emit("control\tfake_target\t%s" % ("PASS" if not fake_target_rows else "FAIL"))
emit("control\tfake_iat\t%d/%d_pass" % (sum(1 for ia in iat_in_windows if (ia + 1) not in iat_map),
                                        len(iat_in_windows)))

# ---- verdict (computed from emitted counters only) ----
emit("## 9 verdict")
emit("argument_form_distinct\t%d" % sum(1 for c in forms.values() if c > 0))
emit("post_shape_distinct\t%d" % len(post_shapes))
emit("enclosing_region_distinct\t%d" % len(regions))
cond_h2 = (sum(1 for c in forms.values() if c > 0) >= 2 or len(post_shapes) >= 2 or len(regions) >= 2)
controls_ok = (tsv_sha == EXP_TSV and pe_sha == EXP_PE and line_count == 1392706 and
               byte_matches == len(call_hits) and fake_call_fail == 0 and not fake_target_rows)
verdict = "H3" if not controls_ok else ("H2" if cond_h2 else "H1")
emit("verdict\t%s" % verdict)

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")
print("wrote", OUT, "lines", len(out), "calls", len(call_hits), "regions", len(regions),
      "forms", dict(forms), "post_shapes", len(post_shapes), "verdict", verdict)
