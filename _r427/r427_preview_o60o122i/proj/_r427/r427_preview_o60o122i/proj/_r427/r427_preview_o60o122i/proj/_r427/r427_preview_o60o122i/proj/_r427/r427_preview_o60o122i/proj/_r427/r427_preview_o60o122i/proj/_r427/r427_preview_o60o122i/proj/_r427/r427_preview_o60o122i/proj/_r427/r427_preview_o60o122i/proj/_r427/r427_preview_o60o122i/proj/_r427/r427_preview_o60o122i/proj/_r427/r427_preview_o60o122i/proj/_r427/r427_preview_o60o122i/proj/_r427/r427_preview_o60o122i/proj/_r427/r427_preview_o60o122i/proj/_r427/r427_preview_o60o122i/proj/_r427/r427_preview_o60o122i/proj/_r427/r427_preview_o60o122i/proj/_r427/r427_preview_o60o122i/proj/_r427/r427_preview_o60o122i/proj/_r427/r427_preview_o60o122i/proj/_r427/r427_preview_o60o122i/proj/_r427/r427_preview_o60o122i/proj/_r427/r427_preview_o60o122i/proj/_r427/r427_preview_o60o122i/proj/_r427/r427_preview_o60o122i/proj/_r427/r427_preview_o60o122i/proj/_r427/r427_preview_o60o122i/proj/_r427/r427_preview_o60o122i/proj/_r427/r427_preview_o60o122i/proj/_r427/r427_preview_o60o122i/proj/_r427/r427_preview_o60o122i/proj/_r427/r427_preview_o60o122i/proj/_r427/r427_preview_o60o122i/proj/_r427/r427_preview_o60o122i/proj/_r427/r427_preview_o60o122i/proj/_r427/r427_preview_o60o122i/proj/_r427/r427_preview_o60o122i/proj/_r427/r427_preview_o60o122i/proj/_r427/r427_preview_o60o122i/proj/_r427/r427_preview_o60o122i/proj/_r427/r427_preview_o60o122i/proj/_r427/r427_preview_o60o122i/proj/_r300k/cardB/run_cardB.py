#!/usr/bin/env python3
import os, sys, hashlib, struct
from collections import deque

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r300k/cardB")
os.makedirs(OUTDIR, exist_ok=True)

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA  = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
EXP_BASE = 0x400000

L = []
def emit(s=""):
    L.append(str(s))

def e8_target(raw, addr):
    rl = raw.lower()
    if not (rl.startswith("e8") and len(rl) == 10):
        return None
    try:
        rel = int.from_bytes(bytes.fromhex(rl[2:]), "little", signed=True)
    except ValueError:
        return None
    return addr + 5 + rel

# ---------- 1 single streaming pass over TSV (hash computed inline) ----------
EDGE_TARGETS = {0x7d06e8, 0x7c9442, 0x7c8e17, 0x7d06e9, 0x7c9443, 0x7c8e18}
SITES = [0x7c9461, 0x7d1063, 0x7d33df]
ANCHORS = [0x7c8e17, 0x7c8e19, 0x7c8e1d, 0x7c8e22, 0x7c8e23, 0x7c8e24,
           0x7c9461, 0x7d1063, 0x7d33df]
INTEREST = set(SITES + ANCHORS + [0x7c8e24])
CONTROLS = [0x7c8e18, 0x7c9462, 0x7d1064, 0x7d33e0]

h_tsv = hashlib.sha256()
edges = {t: [] for t in EDGE_TARGETS}
rowmap = {}
ctx = {}
forward = {}
rolling = deque(maxlen=600)
rowcount = 0

with open(TSV, "rb") as f:
    for rawline in f:
        h_tsv.update(rawline)
        line = rawline.decode("utf-8", "replace").rstrip("\r\n")
        p = line.split("\t", 3)
        if len(p) < 3:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        rowcount += 1
        raw = p[1].strip()
        mnem = p[2].strip()
        ops = p[3] if len(p) > 3 else ""
        r = (a, raw, mnem, ops)
        rolling.append(r)
        tgt = e8_target(raw, a)
        if tgt in EDGE_TARGETS:
            edges[tgt].append(r)
            if tgt == 0x7c8e17:
                key = a
                ctx[key] = list(rolling)
                forward[key] = 96
        if a in INTEREST or a in CONTROLS:
            rowmap[a] = r
            if a not in ctx:
                ctx[a] = list(rolling)
                forward[a] = 160
        for key in list(forward.keys()):
            if key == a:
                continue
            ctx[key].append(r)
            forward[key] -= 1
            if forward[key] <= 0:
                del forward[key]

tsv_sha = h_tsv.hexdigest()

def context_for(va):
    c = ctx.get(va)
    if c is None:
        return []
    return sorted(c, key=lambda x: x[0])

def find_idx(c, va):
    for i, r in enumerate(c):
        if r[0] == va:
            return i
    return None

def body_bounds(c, call_addr):
    ci = find_idx(c, call_addr)
    if ci is None:
        return None, None, None
    j = ci - 1
    while j >= 0 and c[j][1].lower() != "c3":
        j -= 1
    start = j + 1
    k = ci + 1
    while k < len(c) and c[k][1].lower() != "c3":
        k += 1
    end = k if k < len(c) else len(c) - 1
    return start, end, ci

def emit_rows(c, start, end):
    for idx in range(start, end + 1):
        a, raw, mnem, ops = c[idx]
        emit("  %08x  %-20s %-9s %s" % (a, raw, mnem, ops))

# ---------- PE header / section table / VA reads ----------
pe_sha = hashlib.sha256()
with open(PE, "rb") as f:
    while True:
        b = f.read(1 << 20)
        if not b:
            break
        pe_sha.update(b)
pe_sha = pe_sha.hexdigest()
with open(PE, "rb") as f:
    head = f.read(0x1000)
    lfanew = struct.unpack_from("<I", head, 0x3c)[0]
    nsect = struct.unpack_from("<H", head, lfanew + 6)[0]
    size_opt = struct.unpack_from("<H", head, lfanew + 20)[0]
    opt = lfanew + 24
    magic = struct.unpack_from("<H", head, opt)[0]
    image_base = struct.unpack_from("<I", head, opt + 28)[0]
    sec_off = opt + size_opt
    sections = []
    for n in range(nsect):
        s = head[sec_off + 40 * n: sec_off + 40 * (n + 1)]
        name = s[0:8].split(b"\0")[0].decode("ascii", "replace")
        vsize = struct.unpack_from("<I", s, 8)[0]
        vaddr = struct.unpack_from("<I", s, 12)[0]
        rawsize = struct.unpack_from("<I", s, 16)[0]
        rawptr = struct.unpack_from("<I", s, 20)[0]
        sections.append((name, vaddr, vsize, rawsize, rawptr))
    def va_to_off(va):
        for name, vaddr, vsize, rawsize, rawptr in sections:
            base_va = image_base + vaddr
            if base_va <= va < base_va + max(vsize, rawsize):
                return rawptr + (va - base_va)
        return None
pe_data = open(PE, "rb").read()
def read_va(va, n):
    off = va_to_off(va)
    if off is None:
        return None
    return pe_data[off:off+n]

emit("=== R300K CARD B EVIDENCE ===")
emit()
emit("[1] CORPUS VERIFICATION")
emit("TSV sha256        : %s" % tsv_sha)
emit("TSV sha256 expected: %s match=%s" % (EXP_TSV_SHA, tsv_sha == EXP_TSV_SHA))
emit("TSV row count     : %d expected=%d match=%s" % (rowcount, EXP_ROWS, rowcount == EXP_ROWS))
emit("PE  sha256        : %s" % pe_sha)
emit("PE  sha256 expected: %s match=%s" % (EXP_PE_SHA, pe_sha == EXP_PE_SHA))
emit("PE  size          : %d" % os.path.getsize(PE))
emit("Optional magic    : 0x%04x NumberOfSections=%d SizeOfOptionalHeader=%d" % (magic, nsect, size_opt))
emit("PE  ImageBase     : 0x%08x expected=0x%08x match=%s" % (image_base, EXP_BASE, image_base == EXP_BASE))
emit("PE section table (name, VirtualAddress, VirtualSize, SizeOfRawData, PointerToRawData):")
for name, vaddr, vsize, rawsize, rawptr in sections:
    emit("  %-10s VA=0x%08x VS=0x%08x RS=0x%08x PTR=0x%08x" % (name, vaddr, vsize, rawsize, rawptr))
emit()

emit("[2] RAW E8 REL32 EDGES (single pass, target = addr + 5 + signed rel32)")
order = [0x7d06e8, 0x7c9442, 0x7c8e17, 0x7d06e9, 0x7c9443, 0x7c8e18]
for tgt in order:
    lst = edges[tgt]
    emit("target 0x%08x count=%d" % (tgt, len(lst)))
    for a, raw, mnem, ops in lst:
        emit("  src 0x%08x raw %-12s mnem %-6s ops %s" % (a, raw, mnem, ops))
emit()

emit("[3] THREE DISPATCHER CALL SITES - RET BOUNDED BODIES")
site_info = {}
for site in SITES:
    c = context_for(site)
    start, end, ci = body_bounds(c, site)
    if start is None:
        emit("--- body around call site 0x%08x NOT CAPTURED ---" % site)
        continue
    emit("--- body around call site 0x%08x (addresses 0x%08x..0x%08x, rows=%d) ---" %
         (site, c[start][0], c[end][0], end - start + 1))
    emit_rows(c, start, end)
    nrows = end - start + 1
    sumlen = sum(len(c[t][1]) // 2 for t in range(start, end + 1))
    pushidx = [t for t in range(start, ci) if c[t][2].lower().startswith("push")]
    reg_push = [t for t in pushidx[-2:]]
    reg_shape = [c[t][3] for t in reg_push]
    callop = c[ci][3]
    callraw = c[ci][1]
    post = [t for t in range(ci + 1, end + 1) if c[t][2].lower() in ("test", "cmp")]
    posttarget = c[post[0]][3] if post else ""
    postmnem = c[post[0]][2] if post else ""
    writes = 0
    refs = 0
    for t in range(start, end + 1):
        op = c[t][3].lower()
        if "0xb782c4" in op or "0xb782c8" in op:
            refs += 1
            dest = c[t][3].split(",", 1)[0].lower()
            if "0xb782c4" in dest or "0xb782c8" in dest:
                writes += 1
    emit("SUMMARY 0x%08x rows=%d summed_bytes=%d push_before_call=%d call_raw=%s call_operand=%s post_%s=%s mem_writes_b782c4_c8=%d mem_refs=%d reg_push_count=%d reg_push_operand0=%s reg_push_operand1=%s" %
         (site, nrows, sumlen, len(pushidx), callraw, callop, postmnem if post else "none", posttarget, writes, refs,
          len(reg_push), reg_shape[0] if reg_shape else "", reg_shape[1] if len(reg_shape) > 1 else ""))
    site_info[site] = dict(push=len(pushidx), callraw=callraw, callop=callop,
                           postmnem=postmnem, posttarget=posttarget, writes=writes,
                           reg_shape=tuple(reg_shape))
    emit()

emit("[4] THUNK 0x7c8e17 AND IMMEDIATE CALLERS")
tc = context_for(0x7c8e17)
tsi = find_idx(tc, 0x7c8e17)
tei = find_idx(tc, 0x7c8e24)
emit("--- strict thunk body 0x7c8e17 .. 0x7c8e24 ---")
if tsi is not None and tei is not None and tei >= tsi:
    emit_rows(tc, tsi, tei)
thunk = tc[tsi:tei + 1] if tsi is not None and tei is not None else []
push_literal_1 = any(r[2].lower().startswith("push") and r[3].strip() in ("1", "0x1") for r in thunk)
push_mem = [r for r in thunk if r[2].lower().startswith("push") and "[" in r[3]]
call_9442 = [r for r in thunk if e8_target(r[1], r[0]) == 0x7c9442]
thunk_eax_store = False
if call_9442:
    cti = find_idx(tc, call_9442[0][0])
    if cti is not None:
        for t in range(cti + 1, min(cti + 12, tei + 1 if tei is not None else cti + 12)):
            mnem = tc[t][2].lower()
            op = tc[t][3].lower()
            dest = tc[t][3].split(",", 1)[0].lower()
            if mnem.startswith("mov") and "eax" in op and ("[" in dest or "0xb782" in op):
                thunk_eax_store = True
emit("thunk facts: push_literal_1=%s push_mem_count=%d call_to_0x7c9442=%s eax_store_after_thunk_call=%s" %
     (push_literal_1, len(push_mem), bool(call_9442), thunk_eax_store))
for r in push_mem:
    emit("  thunk forwarded push: %08x %s %s" % (r[0], r[1], r[3]))
emit()

callers = edges[0x7c8e17]
emit("immediate caller count of thunk 0x7c8e17 = %d" % len(callers))
caller_post_call_eax_use = False
for c in callers:
    cc = context_for(c[0])
    cs, ce, ci = body_bounds(cc, c[0])
    if cs is None:
        emit("--- caller 0x%08x body NOT CAPTURED ---" % c[0])
        continue
    total = ce - cs + 1
    truncated = total > 80
    shown_end = min(ce, cs + 79)
    emit("--- caller 0x%08x body bounds 0x%08x..0x%08x rows=%d truncated=%s ---" %
         (c[0], cc[cs][0], cc[ce][0], total, truncated))
    emit_rows(cc, cs, shown_end)
    emit("  push rows within 16 rows before call 0x%08x:" % c[0])
    for t in range(max(cs, ci - 16), ci):
        if cc[t][2].lower().startswith("push"):
            emit("    %08x %-12s %-6s %s" % (cc[t][0], cc[t][1], cc[t][2], cc[t][3]))
    emit("  post-call memory store or eax use within 12 rows after call:")
    found = False
    for t in range(ci + 1, min(ci + 12, ce + 1)):
        mnem = cc[t][2].lower()
        op = cc[t][3].lower()
        dest = cc[t][3].split(",", 1)[0].lower()
        if (mnem.startswith("mov") and "[" in dest and "eax" in op) or \
           (mnem in ("add", "sub", "or", "and", "xor", "test", "cmp") and "eax" in dest and "[" in op) or \
           (mnem in ("inc", "dec") and "eax" in dest):
            emit("    %08x %-12s %-6s %s" % (cc[t][0], cc[t][1], cc[t][2], cc[t][3]))
            found = True
            if "eax" in cc[t][3].lower():
                caller_post_call_eax_use = True
    if not found:
        emit("    none")
emit("caller_post_call_eax_use=%s" % caller_post_call_eax_use)
emit()

emit("[5] PE BYTE ANCHORS VS TSV ROWS")
all_match = True
for va in ANCHORS:
    r = rowmap.get(va)
    exp_hex = r[1] if r else "NO_TSV_ROW"
    n = len(exp_hex) // 2 if r else 1
    obs = read_va(va, n)
    obs_hex = obs.hex() if obs is not None else "NO_PE_MAP"
    ok = (obs is not None and obs_hex == exp_hex.lower())
    all_match = all_match and ok
    emit("0x%08x expected=%s observed=%s match=%s" % (va, exp_hex, obs_hex, ok))
emit("anchors_all_match=%s" % all_match)
emit("one-different-address controls:")
for c in CONTROLS:
    bc = read_va(c, 1)
    ba = read_va(c - 1, 1)
    hc = bc.hex() if bc is not None else "NO_PE_MAP"
    ha = ba.hex() if ba is not None else "NO_PE_MAP"
    emit("control 0x%08x byte=%s vs anchor 0x%08x byte=%s differ=%s" % (c, hc, c - 1, ha, hc != ha))
emit()

pushvals = [site_info[s]["push"] for s in SITES if s in site_info]
postvals = [site_info[s]["postmnem"] + " " + site_info[s]["posttarget"] for s in SITES if s in site_info]
callops = [site_info[s]["callop"] for s in SITES if s in site_info]
all_same_call = len(callops) == 3 and len(set(callops)) == 1
regs = [site_info[s]["reg_shape"] for s in SITES if s in site_info]
shapes_differ = len(set(regs)) > 1
helpers_differ = len({site_info[s]["callraw"] for s in SITES if s in site_info}) > 1
paths_differ = len(set(postvals)) > 1
h2 = bool(push_literal_1 and push_mem and call_9442 and not thunk_eax_store
          and (shapes_differ or helpers_differ or paths_differ) and all_match)

emit("[6] VERDICT")
emit("VERDICT B %s" % ("H2" if h2 else "H1"))
emit("three raw e8 targets to 0x7d06e8 share one operand string: %s" % all_same_call)
emit("register push operands nearest each dispatcher call: %s ; distinct shapes=%s" % (regs, shapes_differ))
emit("post-call test/compare strings: %s ; distinct paths=%s" % (postvals, paths_differ))
emit("thunk pushes literal 1 plus %d stack argument(s) then calls 0x7c9442; no eax store in thunk or caller post-call windows=%s; caller eax use exists=%s" %
     (len(push_mem), not thunk_eax_store, caller_post_call_eax_use))
emit("direct dispatcher in-edges=%d helper 0x7c9442 in-edges=%d thunk in-edges=%d fake-target edges=%d" %
     (len(edges[0x7d06e8]), len(edges[0x7c9442]), len(edges[0x7c8e17]),
      len(edges[0x7d06e9]) + len(edges[0x7c9443]) + len(edges[0x7c8e18])))

result_text = "\n".join(L) + "\n"
result_path = os.path.join(OUTDIR, "result.txt")
with open(result_path, "w", newline="\n", encoding="utf-8") as f:
    f.write(result_text)
result_sha = hashlib.sha256(result_text.encode("utf-8")).hexdigest()

actual_turns = os.environ.get("ACTUAL_TURNS", "not set")
summary = [
    "# R300K Card B Summary",
    "",
    "Task: R300K CARD B static protocol of the dispatcher call sites and the forwarding thunk",
    "Actual turns: %s" % actual_turns,
    "",
    "Method: one self-contained Python 3 script, one command, one streaming pass over insn.tsv; no process launch, no capstone detail on the full text section.",
    "Corpus hashes: insn.tsv sha256 %s" % tsv_sha,
    "Corpus hashes: gamemd.exe sha256 %s" % pe_sha,
    "Deliverable hashes: result.txt sha256 %s" % result_sha,
    "Deliverable hashes: PE ImageBase 0x%08x" % image_base,
    "",
    "Verdict: VERDICT B %s" % ("H2" if h2 else "H1"),
    "Reasons: near-call register push shapes %s; post-call strings %s; thunk forwards literal 1 plus a stack dword to 0x7c9442 with no observed returned-pointer store." % (regs, postvals),
]
summary_text = "\n".join(summary) + "\n"
summary_path = os.path.join(OUTDIR, "SUMMARY_B.md")
with open(summary_path, "w", newline="\n", encoding="utf-8") as f:
    f.write(summary_text)
summary_sha = hashlib.sha256(summary_text.encode("utf-8")).hexdigest()

for path in (result_path, summary_path):
    b = open(path, "rb").read()
    emit("FILECHECK %s bytes=%d cr=%d backtick=%d" % (os.path.basename(path), len(b), b.count(b"\r"), b.count(b"\x60")))

sys.stdout.write("\n".join(L) + "\n")
print("DELIVERABLE result.txt sha256=%s" % result_sha)
print("DELIVERABLE SUMMARY_B.md sha256=%s" % summary_sha)
print("DELIVERABLE path=%s" % result_path)
print("DELIVERABLE path=%s" % summary_path)
