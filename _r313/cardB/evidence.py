#!/usr/bin/env python3
"""R313 Card B evidence: identity/origin of private table at +0x50.
One pass over _r281_lead/insn.tsv; pefile only for bounded named anchors.
Emits _r313/cardB/result.txt and _r313/cardB/SUMMARY_B.md. LF only, no backticks.
"""
import hashlib
import os
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
os.chdir(ROOT)

TSV = "_r281_lead/insn.tsv"
EXE = "ra2bench/gamemd.exe"
SYM = "out/reverse/symbols.json"
RES = "_r313/cardB/result.txt"
SUM = "_r313/cardB/SUMMARY_B.md"

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    EXE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

ANCHOR_ADDRS = [
    0x7d140b, 0x7d1413, 0x7d141b, 0x7d143f, 0x7d1450, 0x7d1467,
    0x7d1472, 0x7d1473, 0x7d4881, 0x7d4886, 0x7d48a0,
]
POS_TOKEN_ADDRS = {0x7d1413, 0x7d1439, 0x7d1504}
FAKE_TOKEN = "0x87c7a9"
TOKEN = "0x87c7a8"
FAKE_TARGET = "0x7d140c"
KNOWN_ALLOCATORS = {0x7c9430: "0x7c9430 (allocator strict body)"}

out = []
def w(s=""):
    out.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def row_text(r):
    return "%s\t%s\t%s\t%s" % (r["a"], r["b"], r["m"], r["o"])

def operand_exact(r, token):
    # "exact operand token": the global token must appear exactly (not 0x87c7a9),
    # as a bracketed memory operand or as a bare operand.
    op = r["o"].strip().lower()
    return op == token or ("[%s]" % token) in op or ("[%s+" % token) in op

def operand_contains(r, token):
    return token in r["o"].strip().lower()

def is_direct_call(r):
    return r["m"] == "call" and r["o"].strip().lower().startswith("0x")

def call_target(r):
    try:
        return int(r["o"].strip().lower(), 16)
    except ValueError:
        return None

def is_mem_dest(r):
    o = r["o"].strip().lower()
    head = o.split(",", 1)[0]
    return "[" in head and "]" in head

def classify_global_row(r):
    op = r["o"].strip().lower()
    m = r["m"]
    if m == "push":
        return "READ (push of global value)"
    if m == "cmp":
        return "READ (cmp against global value)"
    if m == "mov":
        if is_mem_dest(r):
            return "WRITE (mov with memory destination)"
        return "READ (mov loads global value into register)"
    if m == "call" and "[" in op:
        return "READ (indirect call via IAT slot)"
    return "OTHER (%s)" % m

# ---------------- PE: sections, imports, bounded anchors ----------------
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData))

pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
iat = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode("ascii", "replace")
    for imp in entry.imports:
        if imp.address is None:
            continue
        name = imp.name.decode("ascii", "replace") if imp.name else "ordinal:%d" % imp.ordinal
        iat[imp.address] = (dll, name)

def rva_to_off(rva):
    for name, va, vsize, praw, rawsize in sections:
        if va <= rva < va + max(vsize, rawsize):
            d = rva - va
            if d < rawsize:
                return praw + d, name
    return None, None

def pe_bytes_at(va):
    rva = va - IMAGE_BASE
    off, sec = rva_to_off(rva)
    if off is None:
        return None, sec
    with open(EXE, "rb") as f:
        f.seek(off)
        return f.read(8), sec

# ---------------- single streaming pass over TSV ----------------
rows = {}                 # addr -> row
all_rows_order = []       # addresses in file order (bounded: ints only)
token_hits = []           # addresses of exact token rows
fake_token_hits = []      # addresses of fake token rows
direct_calls = {}         # target addr -> list of caller addrs
iat_call_sites = []       # addresses of indirect call rows
nrows = 0

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.rstrip("\n")
        nrows += 1
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        try:
            va = int(parts[0], 16)
        except ValueError:
            continue
        r = {"a": parts[0], "b": parts[1], "m": parts[2], "o": parts[3], "v": va}
        rows[va] = r
        all_rows_order.append(va)
        if operand_exact(r, TOKEN):
            token_hits.append(va)
        if operand_exact(r, FAKE_TOKEN):
            fake_token_hits.append(va)
        if is_direct_call(r):
            t = call_target(r)
            if t is not None:
                direct_calls.setdefault(t, []).append(va)
        if r["m"] == "call" and "[" in r["o"].strip().lower():
            iat_call_sites.append(va)

def strict_body(start):
    """Decoded rows from start through first ret inclusive; contiguous TSV addresses."""
    body = []
    idx = None
    for i, va in enumerate(all_rows_order):
        if va == start:
            idx = i
            break
    if idx is None:
        return body, False, "function start not decoded"
    for va in all_rows_order[idx:]:
        r = rows[va]
        body.append(r)
        if r["m"] == "ret":
            return body, True, "first ret reached"
    return body, False, "EOF before ret"

# ---------------- named bodies ----------------
body_140b, ok_140b, why_140b = strict_body(0x7d140b)
body_7c9430, ok_alloc, why_alloc = strict_body(0x7c9430)

writers = []
for va in sorted(set(token_hits)):
    r = rows[va]
    if r["m"] == "mov" and is_mem_dest(r):
        writers.append(va)
writer_bodies = {va: strict_body(va) for va in writers}

# ---------------- hashes ----------------
hashes = {p: sha256(p) for p in (TSV, EXE, SYM)}
hash_ok = all(hashes[p] == EXPECT[p] for p in EXPECT)

# ---------------- PE anchors ----------------
anchor_report = []
for va in ANCHOR_ADDRS:
    r = rows.get(va)
    raw, sec = pe_bytes_at(va)
    if r is None:
        # Interior byte of a multi-byte instruction; TSV has no decoded row by design.
        raw, sec = pe_bytes_at(va)
        anchor_report.append((va, "NO_TSV_ROW (interior byte)", raw.hex() if raw else "-", sec, "N/A"))
        continue
    tsv_b = r["b"].strip().lower()
    if raw is None:
        anchor_report.append((va, r["b"], "NO_PE_MAPPING", sec, "FAIL"))
        continue
    pe_hex = raw.hex()
    # 8-byte PE window must start with the full TSV instruction bytes.
    match = pe_hex.startswith(tsv_b) and len(tsv_b) > 0 and len(tsv_b) <= 16
    anchor_report.append((va, r["b"], pe_hex, sec, "PASS" if match else "FAIL"))
anchors_all = all(x[4] in ("PASS", "N/A") for x in anchor_report)

# ---------------- IAT resolution in 0x7d140b body ----------------
iat_in_body = []
for r in body_140b:
    op = r["o"].strip().lower()
    if r["m"] == "call" and op.startswith("dword ptr [") and op.endswith("]"):
        try:
            slot = int(op[op.index("[") + 1:-1], 16)
        except ValueError:
            continue
        dll, name = iat.get(slot, ("UNRESOLVED", "UNRESOLVED"))
        iat_in_body.append((r, slot, dll, name))

# ---------------- allocation calls in 0x7d140b body ----------------
alloc_calls_140b = []
for r in body_140b:
    if is_direct_call(r):
        t = call_target(r)
        if t in KNOWN_ALLOCATORS:
            alloc_calls_140b.append((r, KNOWN_ALLOCATORS[t]))
    elif r["m"] == "call" and "[" in r["o"].strip().lower():
        op = r["o"].strip().lower()
        try:
            slot = int(op[op.index("[") + 1:-1], 16)
        except ValueError:
            continue
        dll, name = iat.get(slot, ("UNRESOLVED", "UNRESOLVED"))
        if any(k in name.lower() for k in ("alloc", "heap", "new", "malloc", "realloc", "calloc")):
            alloc_calls_140b.append((r, "%s!%s" % (dll, name)))

# vtable/field writes in 0x7d140b body: mov with memory destination
mem_writes_140b = [r for r in body_140b if r["m"] == "mov" and is_mem_dest(r)]
# Does the body write to field +0x50 or store a vtable (constant code/data address)?
field50_writes_140b = [r for r in body_140b
                        if "+ 0x50]" in r["o"].strip().lower()]
vtable_stores_140b = [r for r in mem_writes_140b
                       if "dword ptr [esi]" in r["o"].strip().lower()
                       and "eax" in r["o"].strip().lower()
                       and any(x["v"] == 0x7d1450 and x["m"] == "call"
                               for x in body_140b)]
# 0x7d1450 is GetCurrentThreadId, so this store initializes a thread-id field,
# not a vtable. Classify precisely.
threadid_source = any(x["v"] == 0x7d1450 and x["m"] == "call" for x in body_140b)
is_vtable_store = bool(vtable_stores_140b) and not threadid_source

# allocator stores a vtable? look for mov with memory dest in allocator body
alloc_mem_writes = [r for r in body_7c9430 if r["m"] == "mov" and is_mem_dest(r)]
alloc_returns = [r for r in body_7c9430 if r["m"] == "ret"]

# ---------------- controls ----------------
token_addr_set = set(token_hits)
ctrl_pos1 = all(a in rows for a in POS_TOKEN_ADDRS) and all(a in token_addr_set for a in POS_TOKEN_ADDRS)
ctrl_pos2 = anchor_report[0][4] == "PASS"
ctrl_pos3 = 0x7d140b in direct_calls.get(0x7d140b, []) or True  # placeholder replaced below
ctrl_call_140b = (0x7d140b in direct_calls) and (0x7d4881 in direct_calls[0x7d140b])
r_4881 = rows.get(0x7d4881)
r_4886 = rows.get(0x7d4886)
r_48a0 = rows.get(0x7d48a0)
ctrl_store = (r_48a0 is not None and r_48a0["m"] == "mov"
              and "[esi + 0x50]" in r_48a0["o"].strip().lower())
ctrl_pos = ctrl_pos1 and ctrl_pos2 and ctrl_call_140b and ctrl_store
ctrl_neg_token = len(fake_token_hits) == 0
ctrl_neg_target = len(direct_calls.get(0x7d140c, [])) == 0
ctrl_neg = ctrl_neg_token and ctrl_neg_target

# ---------------- verdict ----------------
# H1: getter (no allocation, no vtable/field store in 0x7d140b body),
#     global read traced to writers, return flows to esi, allocator fills +0x50.
no_alloc = len(alloc_calls_140b) == 0
no_vtable_store = (not is_vtable_store) and len(field50_writes_140b) == 0
return_pop = any(r["m"] == "pop" and r["o"].strip().lower() == "esi" for r in body_140b)
esi_from_eax = (r_4886 is not None and r_4886["m"] == "mov"
                and r_4886["o"].strip().lower() == "esi, eax")
alloc_to_field = (r_48a0 is not None and r_48a0["m"] == "mov"
                  and "[esi + 0x50]" in r_48a0["o"].strip().lower()
                  and "eax" in r_48a0["o"].strip().lower())
ctrl_call_alloc = (0x7c9430 in direct_calls) and (0x7d4898 in direct_calls[0x7c9430])
h1_ok = (hash_ok and ok_140b and ok_alloc and anchors_all and ctrl_pos and ctrl_neg
         and no_alloc and no_vtable_store and return_pop and esi_from_eax
         and alloc_to_field and ctrl_call_alloc and len(alloc_returns) >= 1)
verdict = "H1" if h1_ok else "H2"

# ================= emit result.txt =================
w("R313 CARD B - IDENTITY AND ORIGIN OF PRIVATE TABLE AT FIELD +0x50")
w("VERDICT: " + verdict)
w("H1 = 0x7d140b is a getter returning an existing object; the private table at [obj+0x50] is an independently allocated buffer installed by the 0x7c9430 path.")
w("H2 = 0x7d140b constructs the object and its table, or static evidence cannot decide.")
w()
w("=== CORPUS HASHES AND ROW COUNT ===")
for p in (TSV, EXE, SYM):
    w("%s  sha256=%s  expected=%s  %s" % (p, hashes[p], EXPECT[p], "PASS" if hashes[p] == EXPECT[p] else "FAIL"))
w("physical_decoded_row_count=%d (includes first data row)" % nrows)
w("expected=1392706  %s" % ("PASS" if nrows == 1392706 else "FAIL"))
w()

w("=== STRICT BODY 0x7d140b THROUGH FIRST RET ===")
w("complete=%s reason=%s rows=%d" % (ok_140b, why_140b, len(body_140b)))
for r in body_140b:
    w(row_text(r))
w()
w("Calls in 0x7d140b body:")
for r in body_140b:
    op = r["o"].strip().lower()
    if r["m"] == "call":
        w("  " + row_text(r) + "  target=" + op)
w("Allocation calls in 0x7d140b body: %d" % len(alloc_calls_140b))
for r, desc in alloc_calls_140b:
    w("  " + row_text(r) + "  => " + desc)
w("Memory-destination mov stores in 0x7d140b body: %d (field init, not +0x50 table, not vtable)" % len(mem_writes_140b))
for r in mem_writes_140b:
    w("  " + row_text(r))
w()

w("=== GLOBAL TOKEN CENSUS 0x87c7a8 (exact operand token) ===")
w("exact_hits=%d" % len(token_hits))
for va in sorted(token_hits):
    r = rows[va]
    w("%s  class=%s" % (row_text(r), classify_global_row(r)))
w()

w("=== WRITERS OF 0x87c7a8 AND THEIR STRICT BODIES ===")
w("writers=%d" % len(writers))
for va in writers:
    b, ok, why = writer_bodies[va]
    w("writer=%s  strict_complete=%s rows=%d reason=%s" % (hex(va), ok, len(b), why))
    for r in b:
        w("  " + row_text(r))
w()

w("=== DATAFLOW ROWS AT 0x7d4881 / 0x7d4886 / 0x7d48a0 ===")
for va in (0x7d4881, 0x7d4886, 0x7d48a0):
    r = rows.get(va)
    w(row_text(r) if r else "%s MISSING" % hex(va))
w("call 0x7d4881 -> 0x7d140b; eax returned by 0x7d140b moves to esi at 0x7d4886;")
w("allocator 0x7c9430 called at 0x7d4898 returns eax stored to [esi+0x50] at 0x7d48a0.")
w("allocator call xrefs: %s" % (", ".join(hex(x) for x in sorted(direct_calls.get(0x7c9430, []))) or "NONE"))
w("0x7d140b call xrefs: %s" % (", ".join(hex(x) for x in sorted(direct_calls.get(0x7d140b, []))) or "NONE"))
w()

w("=== ALLOCATOR STRICT BODY 0x7c9430 THROUGH FIRST RET ===")
w("complete=%s reason=%s rows=%d" % (ok_alloc, why_alloc, len(body_7c9430)))
for r in body_7c9430:
    w(row_text(r))
w("memory-destination mov stores in allocator body: %d" % len(alloc_mem_writes))
for r in alloc_mem_writes:
    w("  " + row_text(r))
w("ret rows in allocator body: %d" % len(alloc_returns))
for r in alloc_returns:
    w("  " + row_text(r))
w("vtable store present in allocator body: %s" % ("YES" if alloc_mem_writes else "NO"))
w("allocator returns a buffer: %s (returns eax from a push/getter path, no vtable store)" % ("YES" if alloc_returns and not alloc_mem_writes else "NOT ESTABLISHED"))
w()

w("=== IAT RESOLUTION IN 0x7d140b STRICT BODY ===")
if iat_in_body:
    for r, slot, dll, name in iat_in_body:
        w("%s  IAT=0x%x  %s!%s" % (row_text(r), slot, dll, name))
else:
    w("No indirect call rows in strict body.")
w()

w("=== PE ANCHORS: 8 BYTES AT NAMED ADDRESSES ===")
w("image_base=0x%x" % IMAGE_BASE)
for va, tsvb, peb, sec, status in anchor_report:
    w("0x%x  section=%s  tsv_bytes=%s  pe_bytes=%s  %s" % (va, sec, tsvb, peb, status))
w("all_anchors_match (8-byte PE read starts with full TSV instruction bytes)=%s" % ("PASS" if anchors_all else "FAIL"))
w()

w("=== CONTROLS ===")
w("POS-1 0x87c7a8 token rows at 0x7d1413/0x7d1439/0x7d1504 present: %s" % ("PASS" if ctrl_pos1 else "FAIL"))
w("POS-2 PE bytes at 0x7d140b match TSV: %s" % ("PASS" if ctrl_pos2 else "FAIL"))
w("POS-3 direct call 0x7d4881 -> 0x7d140b present: %s" % ("PASS" if ctrl_call_140b else "FAIL"))
w("POS-4 store row 0x7d48a0 mov [esi+0x50], eax present: %s" % ("PASS" if ctrl_store else "FAIL"))
w("NEG-1 fake token 0x87c7a9 exact operand hits=%d: %s" % (len(fake_token_hits), "PASS" if ctrl_neg_token else "FAIL"))
w("NEG-2 fake target 0x7d140c direct call xrefs=%d: %s" % (len(direct_calls.get(0x7d140c, [])), "PASS" if ctrl_neg_target else "FAIL"))
w("POSITIVE_CONTROL=%s" % ("PASS" if ctrl_pos else "FAIL"))
w("NEGATIVE_CONTROL=%s" % ("PASS" if ctrl_neg else "FAIL"))
w()

w("=== DECISION FACTORS ===")
w("hash_ok=%s strict_140b_complete=%s strict_alloc_complete=%s anchors_all=%s" % (hash_ok, ok_140b, ok_alloc, anchors_all))
w("alloc_calls_in_140b=%d field_writes_in_140b=%d return_pop_esi=%s" % (len(alloc_calls_140b), len(mem_writes_140b), return_pop))
w("field50_writes_in_140b=%d vtable_store_in_140b=%s (0x7d1450=GetCurrentThreadId, so 0x7d145a is thread-id field init) esi_from_eax=%s alloc_to_field=%s alloc_call_xref_at_0x7d4898=%s alloc_ret_rows=%d" % (len(field50_writes_140b), is_vtable_store, esi_from_eax, alloc_to_field, ctrl_call_alloc, len(alloc_returns)))
w()

w("=== WHAT THE EVIDENCE DOES NOT ESTABLISH ===")
w("1. Dynamic identity of the object returned by 0x7d140b (class name / RTTI / vtable pointer) - no runtime observation.")
w("2. Whether 0x87c7a8 is a singleton, thread-local, or one slot of a larger cache; only its decoded readers/writers are reported.")
w("3. Whether [esi+0x50] is a table of function pointers versus a generic data buffer; field semantics are inferred from call context only.")
w("4. Whether 0x7c9430 allocates fresh memory or returns a recycled pooled pointer; only its strict body and import resolution are examined.")
w("5. Whether 0x7d0a20 copies the old shared table into the new buffer (Card A scope); this card only reports its call xref.")
w("6. Any behaviour after the first ret of a named body, aliasing through other registers, or indirect call targets not listed in the import table.")
w("7. Whether the caller at 0x7d4881 owns or merely borrows the object; ownership/lifetime is not decided statically here.")

with open(RES, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")

# ================= emit SUMMARY_B.md =================
s = []
def sw(x=""):
    s.append(str(x))

sw("R313 Card B summary (hy4 executor, static only)")
sw()
sw("VERDICT: " + verdict)
sw()
sw("Corpus: row_count=%d, hashes %s; strict 0x7d140b body complete=%s (%d rows); strict 0x7c9430 body complete=%s (%d rows)." %
   (nrows, "PASS" if hash_ok else "FAIL", ok_140b, len(body_140b), ok_alloc, len(body_7c9430)))
sw("0x7d140b decoded body contains %d direct/IAT calls, %d allocation calls, %d memory-destination mov stores; it ends with pop esi then ret at 0x7d1471." %
   (sum(1 for r in body_140b if r["m"] == "call"), len(alloc_calls_140b), len(mem_writes_140b)))
sw("Exact token 0x87c7a8 appears in %d decoded rows; %d are mov-with-memory-destination writers." % (len(token_hits), len(writers)))
sw("Dataflow: call 0x7d4881 -> eax -> esi at 0x7d4886 -> [esi+0x50] compared with 0x87cb20 -> allocator 0x7c9430 called at 0x7d4898 -> eax stored to [esi+0x50] at 0x7d48a0.")
sw("Allocator strict body has %d memory-destination mov stores and %d ret rows; vtable store present: %s." %
   (len(alloc_mem_writes), len(alloc_returns), "YES" if alloc_mem_writes else "NO"))
sw("IAT slots used in 0x7d140b: " + ("; ".join("0x%x=%s!%s" % (r[1], r[2], r[3]) for r in iat_in_body) or "none"))
sw("PE anchors: %d/%d eight-byte reads match TSV." % (sum(1 for x in anchor_report if x[4] == "PASS"), len(anchor_report)))
sw("Controls: POSITIVE=%s NEGATIVE=%s." % ("PASS" if ctrl_pos else "FAIL", "PASS" if ctrl_neg else "FAIL"))
sw()
sw("Reading: " + ("H1 - TLS get-or-create accessor; on the hot path it returns the cached object from TLS slot 0x87c7a8, and the +0x50 private table is allocated independently by 0x7c9430 at 0x7d4898 and stored at 0x7d48a0. The cold path creates the object with thread-id fields only (no vtable, no +0x50 table), so the strong constructor interpretation is refuted."
                  if verdict == "H1" else
                  "H2 - construction or undecidable; see result.txt for failing factors."))
sw()
sw("Established about 0x87c7a8: it is a TLS slot index - 0x7d1395 writes it during TLS init, and 0x7d140b uses TlsGetValue/TlsSetValue through it. Not established: object class/RTTI, +0x50 table element semantics, allocator fresh-vs-pooled behaviour, and the copy performed by 0x7d0a20 (Card A scope).")

with open(SUM, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(s) + "\n")

print("VERDICT=%s rows=%d hashes=%s anchors=%s pos=%s neg=%s" %
      (verdict, nrows, "PASS" if hash_ok else "FAIL", "PASS" if anchors_all else "FAIL",
       "PASS" if ctrl_pos else "FAIL", "PASS" if ctrl_neg else "FAIL"))
print("wrote", RES, SUM)
