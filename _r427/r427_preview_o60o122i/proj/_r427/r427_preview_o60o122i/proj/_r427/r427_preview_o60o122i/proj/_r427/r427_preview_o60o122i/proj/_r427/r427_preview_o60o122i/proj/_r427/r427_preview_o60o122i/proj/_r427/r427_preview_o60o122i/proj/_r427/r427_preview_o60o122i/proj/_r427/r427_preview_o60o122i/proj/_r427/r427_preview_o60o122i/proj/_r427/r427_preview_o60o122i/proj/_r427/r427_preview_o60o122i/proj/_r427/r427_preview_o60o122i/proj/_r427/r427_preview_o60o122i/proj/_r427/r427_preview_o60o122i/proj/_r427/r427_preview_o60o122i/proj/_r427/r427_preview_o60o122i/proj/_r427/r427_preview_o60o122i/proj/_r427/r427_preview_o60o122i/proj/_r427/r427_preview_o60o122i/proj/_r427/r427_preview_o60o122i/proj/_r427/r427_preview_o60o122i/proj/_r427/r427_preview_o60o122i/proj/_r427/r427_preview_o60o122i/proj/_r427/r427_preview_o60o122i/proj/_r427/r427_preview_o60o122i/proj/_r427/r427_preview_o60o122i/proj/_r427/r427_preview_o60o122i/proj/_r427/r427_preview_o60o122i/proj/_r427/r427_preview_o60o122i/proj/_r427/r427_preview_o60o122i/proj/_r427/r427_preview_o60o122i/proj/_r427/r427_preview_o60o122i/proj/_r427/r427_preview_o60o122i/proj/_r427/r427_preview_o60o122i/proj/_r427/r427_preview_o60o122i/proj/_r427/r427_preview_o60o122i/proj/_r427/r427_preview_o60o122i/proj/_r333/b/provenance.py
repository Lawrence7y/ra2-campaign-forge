#!/usr/bin/env python3
"""R333 Q2: single-pass TSV evidence + single pefile read. Static only."""
import re, sys, hashlib, struct
from collections import deque

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV  = ROOT + "/_r281_lead/insn.tsv"
PEF  = ROOT + "/ra2bench/gamemd.exe"
OUT  = ROOT + "/_r333/b/result.txt"
IMAGE_BASE = 0x400000

GLOBALS = [0x87c584, 0xb78b9c, 0xb782c4]
HELPERS = {0x7c9442, 0x7c946e}
KNOWN   = 0x7e1278
FAKE    = 0x7ffffff0

HEX_RE = re.compile(r"0x([0-9a-fA-F]+)")

NONWRITE = {
    "cmp","test","push","call","jmp","nop","lea","ret","retn","enter","leave",
    "int","int3","icebp","hlt","cdq","cwde","cbw","clc","stc","cmc","std","cld",
    "sahf","lahf","jz","jnz","je","jne","jg","jge","jl","jle","ja","jae","jb",
    "jbe","jc","jnc","jo","jno","js","jns","jp","jnp","jecxz","jcxz","loop",
    "loope","loopne","loopz","loopnz","fld","fstp",
}
RMW = {"xchg","cmpxchg","cmpxchg8b","add","sub","and","or","xor","adc","sbb",
       "inc","dec","neg","not","shl","shr","sal","sar","rol","ror","imul","pop"}

def refs_of(operands):
    return {int(h, 16) for h in HEX_RE.findall(operands)}

def classify(mnem, operands, target):
    """Return read / write / read-write for a global target in one row."""
    m = mnem.lower()
    ops = [o.strip() for o in operands.split(",")]
    idx = None
    for i, o in enumerate(ops):
        if target in refs_of(o):
            idx = i
            break
    if m in NONWRITE:
        return "read"
    if m in RMW:
        return "read-write" if m in {"xchg","cmpxchg","cmpxchg8b"} else "write"
    if idx == 0:
        return "write"
    return "read"

def fmt(addr, b, m, o):
    return "%08x\t%s\t%s\t%s" % (addr, b, m, o)

# ---------- hashes (streamed, not the analysis scan) ----------
def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

tsv_sha, pe_sha = sha(TSV), sha(PEF)

# ---------- single TSV pass ----------
all_targets = set(GLOBALS) | {KNOWN, FAKE}
ref_rows = {g: [] for g in all_targets}          # list of (addr,b,m,o,cls)
write_rows = {g: [] for g in GLOBALS}
physical = 0
parse_fail = 0

window = deque()                                  # last 5 parsed rows (addr,b,m,o)
all_rows = []                                     # captured in the same single pass
call_sites = []                                   # (call_addr, call_mnem, call_ops, list of 5 prior rows)
body = {0x7c9442: {"started":False,"rows":[],"last":None},
        0x7c946e: {"started":False,"rows":[],"last":None}}
body_done = set()

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        physical += 1
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) != 4:
            parse_fail += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        b, m, o = parts[1], parts[2], parts[3]
        row = (addr, b, m, o)
        all_rows.append(row)

        r = refs_of(o)
        hit = r & all_targets
        for g in hit:
            cls = classify(m, o, g) if g in GLOBALS else "control"
            ref_rows[g].append((addr, b, m, o, cls))
            if g in GLOBALS and cls in ("write", "read-write"):
                write_rows[g].append((addr, b, m, o, cls))

        # direct call to helper?
        ml = m.lower()
        if ml == "call" and len(r & HELPERS) == 1 and not o.lower().strip().startswith("dword ptr"):
            tgt = next(iter(r & HELPERS))
            call_sites.append((addr, b, m, o, tgt, list(window)))

        # ret-bounded bodies
        for h in HELPERS:
            st = body[h]
            if h in body_done:
                continue
            if not st["started"]:
                if addr == h:
                    st["started"] = True
                    st["rows"].append(row)
                    if ml.startswith("ret"):
                        st["last"] = addr; body_done.add(h)
            else:
                st["rows"].append(row)
                if ml.startswith("ret"):
                    st["last"] = addr; body_done.add(h)

        window.append(row)
        if len(window) > 5:
            window.popleft()

# ---------- single pefile read ----------
import pefile
pe = pefile.PE(PEF, fast_load=True)
with open(PEF, "rb") as f:
    pedata = f.read()
pe_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData))

def pe_anchor(va):
    rva = va - pe_base
    if rva < 0:
        return ("NOT_MAPPED", "-", "-", "-")
    for name, va0, vsize, rsize, praw in sections:
        if va0 <= rva < va0 + max(vsize, rsize):
            delta = rva - va0
            if delta + 4 <= rsize:
                off = praw + delta
                val = struct.unpack("<I", pedata[off:off+4])[0]
                return (name, "0x%x" % off, "0x%08x" % val, "MAPPED")
            return (name, "-", "-", "NOT_MAPPED_UNINIT")
    return ("NOT_MAPPED", "-", "-", "-")

anchors = {g: pe_anchor(g) for g in GLOBALS}
anchor_known = pe_anchor(KNOWN)
anchor_fake = pe_anchor(FAKE)

# ---------- verdict support ----------
pe_link = any(anchors[g][3] == "MAPPED" and int(anchors[g][2], 16) in HELPERS for g in GLOBALS)
writer_any = any(write_rows[g] for g in GLOBALS)
hard_writers = {g: [r for r in write_rows[g] if r[4] == "write"] for g in GLOBALS}

# call-path link: a global in one of the 5 rows before a direct helper call
callpath = {g: [] for g in GLOBALS}
for caddr, cb, cm, co, tgt, prior in call_sites:
    for g in GLOBALS:
        for pr in prior:
            if g in refs_of(pr[3]):
                callpath[g].append((caddr, tgt, pr))

# bounded writer chain: +/-40 valid rows around each hard writer, any direct helper call
# This uses the all_rows snapshot captured during the single TSV pass.
bounded_chain = {g: [] for g in GLOBALS}
addr_index = {r[0]: i for i, r in enumerate(all_rows)}
for g in GLOBALS:
    for wr in hard_writers[g]:
        wa = wr[0]
        i = addr_index.get(wa)
        if i is None: continue
        lo, hi = max(0, i-40), min(len(all_rows), i+41)
        chain = all_rows[lo:hi]
        linked = [x for x in chain if x[2].lower() == "call" and (refs_of(x[3]) & HELPERS)
                  and not x[3].lower().strip().startswith("dword ptr")]
        bounded_chain[g].append((wa, lo, hi, linked))

# ---------- render ----------
L = []
def w(s=""): L.append(s)

w("R333 Q2 retry callback global provenance verification - static only")
w("corpus sha256: " + tsv_sha)
w("pe sha256: " + pe_sha)
w("physical row count: %d" % physical)
w("parse failure count: %d" % parse_fail)
w("pe image base reported: 0x%x" % pe_base)
w("")

w("=== SECTION 1: decoded operand references (whole corpus) ===")
for g in GLOBALS:
    rows = ref_rows[g]
    w("global 0x%x : total_refs=%d" % (g, len(rows)))
    if len(rows) > 200:
        w("  >200 rows: count=%d ; first 100 and last 100 shown, all write rows shown" % len(rows))
        show = rows[:100] + rows[-100:]
    else:
        show = rows
    for (a, b, m, o, cls) in show:
        w("  " + fmt(a, b, m, o) + "\tCLASS=" + cls)
    if len(rows) > 200:
        w("  -- all write-class rows (full) --")
        for (a, b, m, o, cls) in write_rows[g]:
            w("  " + fmt(a, b, m, o) + "\tCLASS=" + cls)
    w("")

w("=== SECTION 2: PE initialized-data anchors ===")
for g in GLOBALS:
    sec, off, val, st = anchors[g]
    w("global 0x%x : rva=0x%x section=%s file_offset=%s raw32=%s status=%s"
      % (g, g - pe_base, sec, off, val, st))
w("")
w("=== SECTION 3: direct call sites with global in preceding 5 decoded rows ===")
for g in GLOBALS:
    w("global 0x%x : callpath_hits=%d" % (g, len(callpath[g])))
    for caddr, tgt, pr in callpath[g]:
        w("  CALL_SITE 0x%08x -> 0x%x" % (caddr, tgt))
        w("    prior: " + fmt(*pr))
    w("")
w("all direct helper calls (count=%d):" % len(call_sites))
for caddr, cb, cm, co, tgt, prior in call_sites:
    w("  " + fmt(caddr, cb, cm, co) + "\tTARGET=0x%x" % tgt)
    for pr in prior:
        w("    prior: " + fmt(*pr))
w("")

w("=== SECTION 4: strict ret-bounded helper bodies ===")
for h in (0x7c9442, 0x7c946e):
    st = body[h]
    rows = st["rows"]
    w("body 0x%x : started=%s first=%s last=%s row_count=%d"
      % (h, st["started"],
         ("0x%08x" % rows[0][0]) if rows else "-",
         ("0x%08x" % st["last"]) if st["last"] is not None else "-",
         len(rows)))
    for (a, b, m, o) in rows:
        tags = sorted(hex(x) for x in (refs_of(o) & set(GLOBALS)))
        w("  " + fmt(a, b, m, o) + ("\tGLOBALS=" + ",".join(tags) if tags else ""))
    w("")

w("=== SECTION 5: controls ===")
pos_row = [r for r in ref_rows[0xb78b9c]]
w("POS-DECODED (known 0xb78b9c): %s" % (fmt(pos_row[0][0], pos_row[0][1], pos_row[0][2], pos_row[0][3]) if pos_row else "NONE"))
w("POS-DECODED result: %s" % ("PASS" if pos_row else "FAIL"))
w("POS-PE (known 0x7e1278): section=%s file_offset=%s raw32=%s status=%s"
  % (anchor_known[0], anchor_known[1], anchor_known[2], anchor_known[3]))
w("POS-PE result: %s" % ("PASS" if anchor_known[3] == "MAPPED" else "FAIL"))
w("NEG-DECODED (fake 0x7ffffff0): ref_count=%d" % len(ref_rows[FAKE]))
w("NEG-PE (fake 0x7ffffff0): section=%s file_offset=%s raw32=%s status=%s"
  % (anchor_fake[0], anchor_fake[1], anchor_fake[2], anchor_fake[3]))
neg_ok = len(ref_rows[FAKE]) == 0 and anchor_fake[3] != "MAPPED"
w("NEG result: %s" % ("PASS" if neg_ok else "FAIL"))
w("")

w("=== SECTION 6: verdict ===")
w("hard writers (mov/store class) by global:")
for g in GLOBALS:
    w("  0x%x: %d" % (g, len(hard_writers[g])))
    for (a, b, m, o, cls) in hard_writers[g]:
        w("    " + fmt(a, b, m, o) + "\tCLASS=" + cls)
w("PE anchor equals helper pointer: %s" % ("YES" if pe_link else "NO"))
for g in GLOBALS:
    w("  pe 0x%x = %s" % (g, anchors[g][2]))
w("bounded writer chains (40 rows each side, direct helper calls found):")
for g in GLOBALS:
    for wa, lo, hi, linked in bounded_chain[g]:
        w("  writer 0x%x window[0x%x..0x%x] helper_calls=%d" % (wa, all_rows[lo][0], all_rows[hi-1][0], len(linked)))
        for x in linked:
            w("    " + fmt(*x))
w("")
helper_body_refs = {g: [] for g in GLOBALS}
for h in (0x7c9442, 0x7c946e):
    for (a, b, m, o) in body[h]["rows"]:
        for g in (refs_of(o) & set(GLOBALS)):
            helper_body_refs[g].append((h, a, b, m, o))
w("global references inside strict helper bodies:")
for g in GLOBALS:
    w("  0x%x: %d" % (g, len(helper_body_refs[g])))
    for h, a, b, m, o in helper_body_refs[g]:
        w("    helper=0x%x " % h + fmt(a, b, m, o))
w("")
if pe_link or any(bounded_chain[g] for g in GLOBALS) or any(callpath[g] for g in GLOBALS) or any(helper_body_refs[g] for g in GLOBALS):
    verdict = "H1"
elif not writer_any and not pe_link:
    verdict = "H2"
else:
    verdict = "H3"
w("VERDICT: " + verdict)
w("deciding rows / PE values:")
for g in GLOBALS:
    w("  0x%x refs=%d hard_writes=%d callpath=%d helper_body_refs=%d pe=%s"
      % (g, len(ref_rows[g]), len(hard_writers[g]), len(callpath[g]), len(helper_body_refs[g]), anchors[g][2]))

with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write("\n".join(L) + "\n")
print("WROTE", OUT, "lines", len(L))
print("VERDICT", verdict, "physical", physical, "parse_fail", parse_fail)
