#!/usr/bin/env python3
# R357 Card A: one TSV stream, one PE parse, one prior-result read, one emission.
import os, re, sys, hashlib, struct
from collections import defaultdict, deque, Counter

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV  = BASE + "/_r281_lead/insn.tsv"
PE   = BASE + "/ra2bench/gamemd.exe"
PRIOR= BASE + "/_r356/cardA/result.txt"
OUT  = BASE + "/_r357/cardA/result.txt"
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE  = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
TARGET = 0x7ca090
FAKE_TARGET = 0x7ca091
KEYPAT = "lea eax, [eax + esi*IMM + IMM]"
IMG_BASE_EXPECT = 0x400000

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

out = []
def emit(line=""):
    out.append(str(line))

# ---- prior result: once ----
prior_lines = open(PRIOR, "r", encoding="utf-8", newline="").read().splitlines()
site_rows = []
for ln in prior_lines:
    p = ln.split("\t")
    if len(p) >= 13 and p[0] == "site" and p[9] == KEYPAT:
        site_rows.append({"call": p[3], "callb": p[4], "key": p[5], "keyb": p[6],
                          "keym": p[7], "keyo": p[8], "reg": p[10]})
if len(site_rows) != 26:
    emit("FATAL prior key-pattern site count = %d, expected 26" % len(site_rows))
    open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    sys.exit(2)
call_addrs = {int(r["call"], 16): r for r in site_rows}
key_addrs  = {int(r["key"], 16): r for r in site_rows}
# byte-range approximation of the 32-row site windows, used for xref outside count
win_ranges = [(k - 0x100, k) for k in key_addrs]

def in_site_window(addr):
    for lo, hi in win_ranges:
        if lo <= addr <= hi:
            return True
    return False

# ---- PE parse: once ----
import pefile
pe = pefile.PE(PE, fast_load=True)
img_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin-1")
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
pe_data = open(PE, "rb").read()

def va_to_off(va):
    if va >= img_base:
        rva = va - img_base
    else:
        rva = va
    for name, va_s, vsz, raw, rsz, ch in sections:
        s_va = img_base + va_s
        if s_va <= va < s_va + vsz:
            off = raw + (va - s_va)
            return off, name
    return None, None

def pe_bytes(va, n):
    off, sec = va_to_off(va)
    if off is None:
        return None, sec
    if off + n <= len(pe_data):
        return pe_data[off:off+n], sec
    # VA lies in the uninitialized tail of a section (virtual_size > raw_size)
    return b"\x00" * n, sec + ":uninit"

# ---- hashes ----
tsv_hash = sha256(TSV)
pe_hash  = sha256(PE)
prior_hash = sha256(PRIOR)

emit("R357_CARD_A_EVIDENCE")
emit("## 1 provenance")
emit("tsv_path\t" + TSV)
emit("pe_path\t" + PE)
emit("prior_path\t" + PRIOR)
emit("tsv_sha256\t" + tsv_hash)
emit("tsv_expected_sha256\t" + EXPECT_TSV)
emit("tsv_hash_match\t%s" % (tsv_hash == EXPECT_TSV))
emit("pe_sha256\t" + pe_hash)
emit("pe_expected_sha256\t" + EXPECT_PE)
emit("pe_hash_match\t%s" % (pe_hash == EXPECT_PE))
emit("prior_sha256\t" + prior_hash)
emit("image_base\t%08x" % img_base)
emit("image_base_match\t%s" % (img_base == IMG_BASE_EXPECT))
emit("section_count\t%d" % len(sections))
emit("section\tname\tvirtual_address\tvirtual_size\traw_pointer\traw_size\tcharacteristics")
for name, va_s, vsz, raw, rsz, ch in sections:
    emit("section\t%s\t%08x\t%08x\t%08x\t%08x\t%08x" % (name, va_s, vsz, raw, rsz, ch))

# ---- streaming helpers ----
REGS = {"eax":"eax","ax":"eax","al":"eax","ah":"eax","ebx":"ebx","bx":"ebx","bl":"ebx","bh":"ebx",
        "ecx":"ecx","cx":"ecx","cl":"ecx","ch":"ecx","edx":"edx","dx":"edx","dl":"edx","dh":"edx",
        "esi":"esi","si":"esi","sil":"esi","edi":"edi","di":"edi","dil":"edi",
        "ebp":"ebp","bp":"ebp","bpl":"ebp","esp":"esp","sp":"esp","spl":"esp"}
ALLREGS = set(REGS)
NONWRITE = {"cmp","test","push","ret","retn","jmp","je","jne","jz","jnz","call","nop",
            "int3","leave","hlt","ja","jb","jg","jl","jge","jle","jbe","jae","js","jns",
            "jo","jno","jp","jnp","loop","loope","loopne"}
HEXRE = re.compile(r"0x[0-9a-fA-F]+")
DECRE = re.compile(r"(?<![0-9A-Za-z_])\d+")

def norm_ops(ops):
    def rh(m):
        v = int(m.group(0), 16)
        return "GLOBAL" if v >= 0x400000 else "IMM"
    s = HEXRE.sub(rh, ops)
    s = DECRE.sub("IMM", s)
    return s

def globals_in(ops):
    g = set()
    for m in HEXRE.finditer(ops):
        v = int(m.group(0), 16)
        # normalize both RVA operands and already-VA values to VA
        if 0x1000 <= v < 0xc00000:
            va = v + img_base if v < img_base else v
            if img_base + 0x1000 <= va < img_base + 0xc00000:
                g.add(va)
    return g

def dest_reg(mn, ops):
    try:
        first = ops.split(",")[0].strip()
    except Exception:
        return None
    if mn in NONWRITE:
        return None
    if first in ALLREGS:
        return REGS[first]
    return None

def src_regs(mn, ops, dest):
    found = []
    for tok in re.findall(r"[A-Za-z][A-Za-z0-9]*", ops):
        if tok in ALLREGS:
            r = REGS[tok]
            if r != dest and r not in found:
                found.append(r)
    return found

def call_target(addr, by):
    if len(by) < 5 or by[0] != 0xe8:
        return None
    disp = struct.unpack("<i", by[1:5])[0]
    return (addr + 5 + disp) & 0xffffffff

# ---- single bounded TSV streaming pass ----
WINSIZE = 128
window = deque(maxlen=WINSIZE)
win_by_key = {}
call_by_addr = {}
keyrow_by_addr = {}
total_lines = 0
parse_failures = 0
fake_target_calls = 0
global_total = Counter()
global_outside = Counter()

with open(TSV, "r", encoding="utf-8", newline="") as f:
    for line in f:
        total_lines += 1
        p = line.rstrip("\r\n").split("\t")
        if len(p) != 4:
            parse_failures += 1
            continue
        try:
            addr = int(p[0], 16)
            by = bytes.fromhex(p[1])
        except Exception:
            parse_failures += 1
            continue
        mn, ops = p[2], p[3]
        row = (addr, p[1], mn, ops)
        window.append(row)
        # whole-corpus xref scan for this row (bounded counters only)
        for m in HEXRE.finditer(ops):
            v = int(m.group(0), 16)
            if v >= 0x400000:
                global_total[v] += 1
                if not in_site_window(addr):
                    global_outside[v] += 1
        # fake target E8 count
        if mn == "call" and len(by) >= 5 and by[0] == 0xe8:
            if call_target(addr, by) == FAKE_TARGET:
                fake_target_calls += 1
        # key-write window capture
        if addr in key_addrs:
            keyrow_by_addr[addr] = row
            W = list(window)[:-1]
            # bound to ret-bounded enclosing region
            last_ret = -1
            for i, rr in enumerate(W):
                if rr[2].startswith("ret"):
                    last_ret = i
            W = W[last_ret + 1:]
            win_by_key[addr] = W
        if addr in call_addrs:
            call_by_addr[addr] = row

parsed_rows = total_lines - parse_failures

# ---- site verification ----
emit("## 2 site rows and byte verification")
emit("site_count\t%d" % len(site_rows))
emit("site\tcall_addr\tcall_bytes\tcall_mnemonic\tcall_operands\tdecoded_target\ttarget_ok\tpe_bytes\tpe_tsv_match\tkey_addr\tkey_bytes\tkey_mnemonic\tkey_operands\tkey_pe_bytes\tkey_pe_tsv_match")
site_verified = 0
site_pe_ok = 0
key_pe_ok = 0
for r in site_rows:
    ca = int(r["call"], 16)
    ka = int(r["key"], 16)
    crow = call_by_addr.get(ca)
    ct = call_target(ca, bytes.fromhex(crow[1])) if crow else None
    cpe, _ = pe_bytes(ca, 5)
    cb = crow[1] if crow else "none"
    cm = crow[2] if crow else "none"
    co = crow[3] if crow else "none"
    ctok = (ct == TARGET)
    cmatch = (cpe is not None and cpe.hex() == cb)
    # key row: captured during streaming
    krow = keyrow_by_addr.get(ka)
    kb = krow[1] if krow else "none"
    km = krow[2] if krow else r["keym"]
    ko = krow[3] if krow else r["keyo"]
    kpe, _ = pe_bytes(ka, len(r["keyb"]) // 2)
    kmatch = (kpe is not None and kpe.hex() == r["keyb"] and kb == r["keyb"])
    if ctok and cmatch:
        site_verified += 1
    if cmatch:
        site_pe_ok += 1
    if kmatch:
        key_pe_ok += 1
    emit("site\t%08x\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%08x\t%s\t%s\t%s\t%s\t%s" % (
        ca, cb, cm, co, ("%08x" % ct if ct is not None else "none"), ctok,
        (cpe.hex() if cpe is not None else "none"), cmatch,
        ka, kb, km, ko, (kpe.hex() if kpe is not None else "none"), kmatch))
emit("sites_decoded_e8_to_target\t%d" % site_verified)
emit("sites_pe_tsv_bytes_match\t%d" % site_pe_ok)
emit("keywrites_pe_tsv_bytes_match\t%d" % key_pe_ok)

# ---- producer chain ----
emit("## 3 producer chains (step0 nearest write inside 32-row window, then up to two steps within ret-bounded region)")
emit("site\tcall_addr\tchain\tstep\taddr\tbytes\tmnemonic\toperands\tnormalized_class\tglobals")
emitted_classes = Counter()
emitted_globals = set()
site_classes = {}
site_global_flag = {}
step0_class = {}

def find_write(region, upto_idx, reg, window_rows=32):
    lo = max(0, upto_idx - window_rows + 1)
    for i in range(upto_idx, lo - 1, -1):
        rr = region[i]
        if dest_reg(rr[2], rr[3]) == reg:
            return i
    return None

def chain_for(region, reg, key_idx, max_steps=3):
    steps = []
    cur_reg = reg
    bound = key_idx
    for _ in range(max_steps):
        idx = find_write(region, bound, cur_reg, 32)
        if idx is None:
            break
        steps.append((idx, region[idx]))
        src = src_regs(region[idx][2], region[idx][3], cur_reg)
        if not src:
            break
        cur_reg = src[0]
        bound = idx - 1
        if bound < 0:
            break
    return steps

for r in site_rows:
    ca = int(r["call"], 16)
    ka = int(r["key"], 16)
    W = win_by_key.get(ka, [])
    # find key row index inside W (it may be the last captured row)
    key_idx = len(W) - 1
    for i, rr in enumerate(W):
        if rr[0] == ka:
            key_idx = i
            break
    site_cls_parts = []
    has_g = False
    for chain_name, reg in (("esi", "esi"), ("eax", "eax")):
        steps = chain_for(W, reg, key_idx, 3)
        step0_class[("%08x" % ca, chain_name)] = (norm_ops(steps[0][1][3]) if steps else "none")
        for si, (idx, rr) in enumerate(steps):
            addr, bh, mn, ops = rr
            nc = norm_ops(ops)
            gs = globals_in(ops)

            emitted_classes[nc] += 1
            emitted_globals |= gs
            if gs:
                has_g = True
            emit("site\t%08x\t%s\t%d\t%08x\t%s\t%s\t%s\t%s\t%s" % (
                ca, chain_name, si, addr, bh, mn, ops, nc,
                (",".join("0x%x" % g for g in sorted(gs)) if gs else "none")))
        if not steps:
            emit("site\t%08x\t%s\t%d\tnone\tnone\tnone\tnone\tnone\tnone" % (ca, chain_name, -1))
    site_classes["%08x" % ca] = "|".join(
        [step0_class.get(("%08x" % ca, "esi"), "none"),
         step0_class.get(("%08x" % ca, "eax"), "none")])
    site_global_flag["%08x" % ca] = has_g

# ---- statistics ----
emit("## 4 statistics")
emit("distinct_producer_classes\t%d" % len(emitted_classes))
emit("distinct_emitted_global_bases\t%d" % len(emitted_globals))
cc = emitted_classes.most_common()
if cc:
    emit("top_producer_class\t%s\t%d" % (cc[0][0], cc[0][1]))
else:
    emit("top_producer_class\tnone\t0")
site_cls_counter = Counter(site_classes.values())
scc = site_cls_counter.most_common()
if scc:
    emit("top_site_class\t%s\t%d" % (scc[0][0].replace("\t", " "), scc[0][1]))
else:
    emit("top_site_class\tnone\t0")
emit("distinct_site_classes\t%d" % len(site_cls_counter))
emit("sites_with_global_in_chain\t%d" % sum(1 for v in site_global_flag.values() if v))
emit("producer_class\tsites")
for k, v in cc:
    emit("producer_class\t%s\t%d" % (k.replace("\t", " "), v))
emit("site_class\tsites")
for k, v in scc:
    emit("site_class\t%s\t%d" % (k.replace("\t", " "), v))

emit("## 5 concrete global bases: PE memory bytes and section")
emit("global_bases\tcount")
for g in sorted(emitted_globals):
    emit("global_bases\t0x%x\t%d" % (g, global_total.get(g, 0)))
emit("global\tva\tsection\tdword4_le\tqword8_le\tread_ok")
for g in sorted(emitted_globals):
    b4, sec = pe_bytes(g, 4)
    b8, _ = pe_bytes(g, 8)
    emit("global\t0x%x\t%s\t%s\t%s\t%s" % (
        g, (sec if sec else "unmapped"),
        (b4.hex() if b4 is not None else "none"),
        (b8.hex() if b8 is not None else "none"),
        (b4 is not None and b8 is not None)))

emit("## 6 second independent statistic: whole-corpus xrefs")
emit("global\tva\twhole_corpus_xrefs\txrefs_outside_site_windows\txrefs_zero_outside")
zero_out = 0
for g in sorted(emitted_globals):
    tot = global_total.get(g, 0)
    outc = global_outside.get(g, 0)
    z = (outc == 0)
    if z:
        zero_out += 1
    emit("global\t0x%x\t%d\t%d\t%s" % (g, tot, outc, z))
emit("globals_with_zero_outside_xrefs\t%d" % zero_out)

# ---- fake controls ----
emit("## 7 fake controls")
emit("fake_target\t0x%x" % FAKE_TARGET)
emit("fake_target_e8_call_rows\t%d" % fake_target_calls)
emit("fake_target_negative_control\t%s" % (fake_target_calls == 0))
fake_class = "mov ebp, dword ptr [GLOBAL + eax*8]"
emit("fake_producer_class\t%s" % fake_class)
emit("fake_producer_class_matches\t%d" % emitted_classes.get(fake_class, 0))
emit("fake_producer_class_negative_control\t%s" % (emitted_classes.get(fake_class, 0) == 0))
emit("site_plus_one_control\taddr\tsite_bytes\tfake_addr\tfake_bytes\tfake_target\tfake_is_e8_to_target")
plus_one_fail = 0
for r in site_rows:
    ca = int(r["call"], 16)
    fa = ca + 1
    fb, _ = pe_bytes(fa, 5)
    isfake = (fb is not None and call_target(fa, fb) == TARGET)
    if isfake:
        plus_one_fail += 1
    emit("site_plus_one_control\t%08x\t%s\t%08x\t%s\t%08x\t%s" % (
        ca, r["callb"], fa, (fb.hex() if fb is not None else "none"), TARGET, isfake))
emit("site_plus_one_negative_control\t%s" % (plus_one_fail == 0))

# ---- controls and verdict ----
emit("## 8 controls and verdict")
hash_ok = (tsv_hash == EXPECT_TSV and pe_hash == EXPECT_PE)
row_ok = (total_lines == EXPECT_ROWS and parse_failures == 0)
byte_ok = (site_verified == 26 and site_pe_ok == 26 and key_pe_ok == 26)
fake_ok = (fake_target_calls == 0 and emitted_classes.get(fake_class, 0) == 0 and plus_one_fail == 0)
h1A = (scc[0][1] >= 16) if scc else False
h1B = (sum(1 for v in site_global_flag.values() if v) >= 16)
distinct_site_cls = len(site_cls_counter)
if not (hash_ok and row_ok and byte_ok and fake_ok):
    verdict = "H3"
elif h1A and h1B and distinct_site_cls < 6:
    verdict = "H1"
else:
    verdict = "H2"
emit("control\thash_tsv\t%s" % (tsv_hash == EXPECT_TSV))
emit("control\thash_pe\t%s" % (pe_hash == EXPECT_PE))
emit("control\trow_count\t%s" % (total_lines == EXPECT_ROWS))
emit("control\tparse_failures_zero\t%s" % (parse_failures == 0))
emit("control\ttsv_physical_lines\t%d" % total_lines)
emit("control\ttsv_parsed_rows\t%d" % parsed_rows)
emit("control\ttsv_parse_failures\t%d" % parse_failures)
emit("control\timage_base\t%s" % (img_base == IMG_BASE_EXPECT))
emit("control\tpe_tsv_bytes_at_all_sites\t%s" % byte_ok)
emit("control\tfake_target_negative\t%s" % (fake_target_calls == 0))
emit("control\tfake_producer_class_negative\t%s" % (emitted_classes.get(fake_class, 0) == 0))
emit("control\tsite_plus_one_negative\t%s" % (plus_one_fail == 0))
emit("control\tsite_count_exactly_26\t%s" % (len(site_rows) == 26))
emit("controls_all_pass\t%s" % (hash_ok and row_ok and byte_ok and fake_ok))
emit("h1_top_site_class_count\t%d" % (scc[0][1] if scc else 0))
emit("h1_sites_with_global_chain\t%d" % sum(1 for v in site_global_flag.values() if v))
emit("h2_distinct_site_classes\t%d" % distinct_site_cls)
emit("VERDICT\t%s" % verdict)

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")

# ---- stdout summary (one shot) ----
print("R357_CARD_A_DONE")
print("tsv_lines=%d parse_fail=%d tsv_hash_ok=%s pe_hash_ok=%s prior_hash=%s" % (
    total_lines, parse_failures, tsv_hash == EXPECT_TSV, pe_hash == EXPECT_PE, prior_hash))
print("site_count=%d decoded_ok=%d site_pe=%d key_pe=%d" % (
    len(site_rows), site_verified, site_pe_ok, key_pe_ok))
print("distinct_classes=%d distinct_site_classes=%d top_class=%s/%d top_site_class=%s/%d" % (
    len(emitted_classes), distinct_site_cls,
    (cc[0][0] if cc else "none"), (cc[0][1] if cc else 0),
    (scc[0][0] if scc else "none"), (scc[0][1] if scc else 0)))
print("emitted_globals=%d sites_with_global=%d zero_outside_globals=%d" % (
    len(emitted_globals), sum(1 for v in site_global_flag.values() if v), zero_out))
print("fake_target_calls=%d fake_class_matches=%d plus_one_fail=%d" % (
    fake_target_calls, emitted_classes.get(fake_class, 0), plus_one_fail))
print("VERDICT=%s" % verdict)
print("out_lines=%d out=%s" % (len(out), OUT))
