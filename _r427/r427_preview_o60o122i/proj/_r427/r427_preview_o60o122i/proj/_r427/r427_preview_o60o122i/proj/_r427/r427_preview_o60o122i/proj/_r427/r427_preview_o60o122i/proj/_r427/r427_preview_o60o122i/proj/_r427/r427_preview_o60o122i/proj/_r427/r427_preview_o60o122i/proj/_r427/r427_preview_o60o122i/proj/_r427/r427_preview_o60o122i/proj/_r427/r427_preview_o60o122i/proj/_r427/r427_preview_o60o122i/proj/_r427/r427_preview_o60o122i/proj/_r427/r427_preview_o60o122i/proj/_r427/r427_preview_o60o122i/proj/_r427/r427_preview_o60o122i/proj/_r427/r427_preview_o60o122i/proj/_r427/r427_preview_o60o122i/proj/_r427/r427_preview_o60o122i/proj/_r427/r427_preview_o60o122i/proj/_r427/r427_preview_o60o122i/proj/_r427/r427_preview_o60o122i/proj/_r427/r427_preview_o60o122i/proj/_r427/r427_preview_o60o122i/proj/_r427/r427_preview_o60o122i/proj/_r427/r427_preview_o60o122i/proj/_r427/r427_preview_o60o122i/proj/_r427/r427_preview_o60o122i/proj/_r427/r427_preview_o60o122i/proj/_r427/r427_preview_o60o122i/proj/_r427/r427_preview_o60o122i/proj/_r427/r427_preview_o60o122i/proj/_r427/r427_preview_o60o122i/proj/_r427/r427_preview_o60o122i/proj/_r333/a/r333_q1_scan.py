#!/usr/bin/env python3
"""R333-A: one-pass static evidence collection. No gamemd.exe execution, no Capstone detail."""
import hashlib
import pefile

CORPUS = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PEPATH = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r333/a/result.txt"

F_ALLOC = 0x7CD93C
F_CONS = 0x7D1386
CALLER_LO = 0x7CD80F
CALLER_HI = 0x7CD90B
WIN_LO = 0x7CD874
WIN_HI = 0x7CD87A
FAKE = 0x7FFFFFF0
ANCHORS = (0x7CD872, 0x7CD874, 0x7CD87A, F_ALLOC, F_CONS)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def opint(op):
    s = op.strip().lower()
    if s.startswith("0x"):
        try:
            return int(s, 16)
        except ValueError:
            return None
    try:
        return int(s, 16)
    except ValueError:
        return None


def destregs(mn, ops):
    """Explicit register writes; call/pop handled by caller classification."""
    first = ops.split(",")[0].strip().lower() if ops else ""
    return first if first in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp", "esp") else ""


def fmt(rows):
    return ["  %06x  %-20s %-8s %s" % (a, b, m, o) for (a, b, m, o) in rows]


# ---- single streaming pass over the TSV ----
def ret_bounded(rows, entry):
    """First ret in ascending address order bounds the strict body inclusively."""
    out = []
    for r in rows:
        out.append(r)
        if r[2].lower().startswith("ret"):
            break
    return out


rows_alloc = []
rows_cons = []
rows_caller = []
call_targets_alloc = []
rows_at_87a = []
rows_at_fake = []
rows_at_872 = []
rows_d5f31 = []
rows_d5ef8 = []
calls_to_fake = []
physical = 0
failures = 0

with open(CORPUS, "r", encoding="ascii", errors="replace") as fh:
    for line in fh:
        physical += 1
        line = line.rstrip("\r\n")
        p = line.split("\t")
        if len(p) < 4:
            failures += 1
            continue
        try:
            addr = int(p[0].strip(), 16)
        except ValueError:
            failures += 1
            continue
        rec = (addr, p[1].strip(), p[2].strip(), p[3].strip())
        a, b, mn, ops = rec

        if F_ALLOC <= addr <= F_ALLOC + 0x300:
            rows_alloc.append(rec)
        if F_CONS <= addr <= F_CONS + 0x300:
            rows_cons.append(rec)
        if CALLER_LO <= addr <= CALLER_HI:
            rows_caller.append(rec)
        if mn == "call" and opint(ops) == F_ALLOC:
            call_targets_alloc.append(rec)
        if 0x7D5F31 <= addr <= 0x7D5F31 + 0x200:
            rows_d5f31.append(rec)
        if 0x7D5EF8 <= addr <= 0x7D5EF8 + 0x200:
            rows_d5ef8.append(rec)
        if addr == WIN_HI:
            rows_at_87a.append(rec)
        if addr == 0x7CD872:
            rows_at_872.append(rec)
        if addr == FAKE:
            rows_at_fake.append(rec)
        if mn == "call" and opint(ops) == FAKE:
            calls_to_fake.append(rec)

for name, lst in (("alloc", rows_alloc), ("cons", rows_cons), ("caller", rows_caller)):
    lst.sort(key=lambda r: (r[0], r[1]))

body_d5f31 = ret_bounded(sorted(rows_d5f31, key=lambda r: r[0]), 0x7D5F31)
body_d5ef8 = ret_bounded(sorted(rows_d5ef8, key=lambda r: r[0]), 0x7D5EF8)


body_alloc = ret_bounded(rows_alloc, F_ALLOC)
body_cons = ret_bounded(rows_cons, F_CONS)

calls_in_alloc = [(r[0], opint(r[3])) for r in body_alloc if r[2] == "call" and opint(r[3]) is not None]
stack_adj_alloc = [r for r in body_alloc if r[2] in ("add", "sub") and r[3].split(",")[0].strip().lower() in ("esp", "sp")]
push_1c_alloc = [r for r in body_alloc if r[2] == "push" and opint(r[3]) == 0x1C]
writes_eax_ecx_alloc = [r for r in body_alloc if destregs(r[2], r[3]) in ("eax", "ecx") or (r[2] == "pop" and r[3].strip().lower() in ("eax", "ecx"))]
ret_idx_alloc = next((i for i, r in enumerate(body_alloc) if r[2].lower().startswith("ret")), -1)
tail_writes_alloc = [r for r in body_alloc[max(0, ret_idx_alloc - 6):ret_idx_alloc + 1] if destregs(r[2], r[3]) in ("eax", "ecx") or (r[2] == "pop" and r[3].strip().lower() in ("eax", "ecx"))]

prelude = [r for r in rows_caller if r[0] < WIN_LO]
window = [r for r in rows_caller if WIN_LO <= r[0] <= WIN_HI]
writes_window = []
for r in window:
    d = destregs(r[2], r[3])
    implicit = ""
    if r[2] == "call":
        implicit = "implicit EAX return write"
    elif r[2] == "pop" and r[3].strip().lower() in ("eax", "ecx"):
        implicit = "explicit " + r[3].strip().lower() + " write"
    if d in ("eax", "ecx") or implicit:
        writes_window.append((r, d, implicit))

calls_in_cons = [(r[0], opint(r[3])) for r in body_cons if r[2] == "call" and opint(r[3]) is not None]
reg_uses_cons = [r for r in body_cons if any(reg in (" " + r[3].lower()) or (" " + r[3].lower()).find(reg + ",") >= 0 or (" " + r[3].lower()).find(reg + " ") >= 0 for reg in ("eax", "ecx", "edx"))]
eax_writes_cons = [r for r in body_cons if destregs(r[2], r[3]) == "eax" or (r[2] == "pop" and r[3].strip().lower() == "eax") or r[2] == "call"]

# ---- one pefile read for all anchors ----
pe = pefile.PE(PEPATH)
base = pe.OPTIONAL_HEADER.ImageBase
anchors = []
with open(PEPATH, "rb") as fh:
    for va in ANCHORS:
        off = pe.get_offset_from_rva(va - base)
        fh.seek(off)
        raw = fh.read(8)
        anchors.append((va, off, raw.hex()))
    # Size-class table read by 0x7d5f31: entries [0x87cba8,0x87cc38) step 8, low dword is size.
    tbl_va, tbl_end = 0x87CBA8, 0x87CC38
    toff = pe.get_offset_from_rva(tbl_va - base)
    fh.seek(toff)
    tbl = fh.read(tbl_end - tbl_va)
size_classes = [int.from_bytes(tbl[i:i + 4], "little") for i in range(0, len(tbl), 8)]

# ---- emit ----
L = []
add = L.append
add("R333-A Q1 static evidence report")
add("corpus_sha256=" + sha256(CORPUS))
add("pe_sha256=" + sha256(PEPATH))
add("physical_rows=%d parse_failures=%d" % (physical, failures))
add("image_base=0x%x" % base)
add("")
add("=== 1. strict ret-bounded body of 0x%x ===" % F_ALLOC)
add("first=0x%x last=0x%x rows=%d entry_row_present=%s last_is_ret=%s" % (
    body_alloc[0][0] if body_alloc else 0,
    body_alloc[-1][0] if body_alloc else 0,
    len(body_alloc),
    bool(body_alloc and body_alloc[0][0] == F_ALLOC),
    bool(body_alloc and body_alloc[-1][2].lower().startswith("ret"))))
add("full_decoded_rows:")
L.extend(fmt(body_alloc))
add("direct_call_targets=" + ",".join(("0x%x@0x%x" % (t, a)) for a, t in calls_in_alloc) or "direct_call_targets=NONE")
add("stack_adjustments:")
L.extend(fmt(stack_adj_alloc) or ["  NONE"])
add("push_immediate_0x1c:")
L.extend(fmt(push_1c_alloc) or ["  NONE"])
add("all_eax_or_ecx_writes:")
L.extend(fmt(writes_eax_ecx_alloc) or ["  NONE"])
add("tail_eax_or_ecx_writes_before_ret:")
L.extend(fmt(tail_writes_alloc) or ["  NONE"])
add("")
add("=== 1b. callees of 0x%x judged for allocator-like behavior ===" % F_ALLOC)
for title, body in (("0x7d5ef8", body_d5ef8), ("0x7d5f31", body_d5f31)):
    add("%s first=0x%x last=0x%x rows=%d last_is_ret=%s" % (
        title, body[0][0] if body else 0, body[-1][0] if body else 0, len(body),
        bool(body and body[-1][2].lower().startswith("ret"))))
    L.extend(fmt(body) or ["  NONE"])
    add("%s push_0x1c=%d stack_adj=%d" % (
        title,
        sum(1 for r in body if r[2] == "push" and opint(r[3]) == 0x1C),
        sum(1 for r in body if r[2] in ("add", "sub") and r[3].startswith("esp"))))
add("")
add("=== 2. decoded direct call sites into 0x%x (whole corpus) ===" % F_ALLOC)
add("count=%d" % len(call_targets_alloc))
for r in call_targets_alloc:
    add("  0x%x  operand=%s  bytes=%s" % (r[0], r[3], r[1]))
add("")
add("=== 3. EAX/ECX writes in caller window 0x%x..0x%x ===" % (WIN_LO, WIN_HI))
add("strict_caller_rows=0x%x..0x%x rows=%d" % (CALLER_LO, CALLER_HI, len(rows_caller)))
add("all_rows_in_window(0x7cd874..0x7cd87a):")
add("prelude_at_0x7cd872(exact preceding push):")
L.extend(fmt(rows_at_872) or ["  NONE"])
L.extend(fmt(window) or ["  NONE"])
add("eax_ecx_writes_in_window:")
for r, d, imp in writes_window:
    add("  0x%x  %s %s  dest=%s %s" % (r[0], r[2], r[3], d or "-", imp))
add("")
add("=== 4. strict ret-bounded body of 0x%x ===" % F_CONS)
add("first=0x%x last=0x%x rows=%d entry_row_present=%s last_is_ret=%s" % (
    body_cons[0][0] if body_cons else 0,
    body_cons[-1][0] if body_cons else 0,
    len(body_cons),
    bool(body_cons and body_cons[0][0] == F_CONS),
    bool(body_cons and body_cons[-1][2].lower().startswith("ret"))))
add("full_decoded_rows:")
L.extend(fmt(body_cons))
add("register_argument_uses(eax/ecx/edx):")
L.extend(fmt(reg_uses_cons) or ["  NONE"])
add("eax_return_writes_or_call_returns:")
L.extend(fmt(eax_writes_cons) or ["  NONE"])
add("direct_call_targets=" + ",".join(("0x%x@0x%x" % (t, a)) for a, t in calls_in_cons) or "direct_call_targets=NONE")
add("")
add("=== 5. PE raw32 anchors (8 bytes each, pefile) ===")
for va, off, raw in anchors:
    add("0x%x file_off=0x%x raw32=%s" % (va, off, raw))
add("")
add("=== 5b. size-class table read by 0x7d5f31 ===")
add("table=0x%x..0x%x entries=%d" % (tbl_va, tbl_end, len(size_classes)))
add("size_classes=" + ",".join("0x%x" % s for s in size_classes))
add("0x1c_is_known_size_class=%s at_index=%d" % (
    0x1C in size_classes,
    size_classes.index(0x1C) if 0x1C in size_classes else -1))
add("lookup_loop: 7d5f3f eax=0x87cba8; 7d5f48 add eax,8; 7d5f4c cmp eax,0x87cc38; 7d5f51 jl 7d5f44; 7d5f59 cmp edx,[esi+0x87cba8]")
add("")
add("=== 6. controls ===")
ok1 = bool(call_targets_alloc)
add("positive_control_call_into_0x%x=%s" % (F_ALLOC, "PASS" if ok1 else "FAIL"))
if ok1:
    add("  0x%x %s %s" % (call_targets_alloc[0][0], call_targets_alloc[0][2], call_targets_alloc[0][3]))
ok2 = bool(rows_at_87a)
add("positive_control_row_at_0x%x=%s" % (WIN_HI, "PASS" if ok2 else "FAIL"))
for r in rows_at_87a:
    add("  0x%x %s %s" % (r[0], r[2], r[3]))
ok3 = (not rows_at_fake) and (not calls_to_fake)
add("negative_control_fake_0x%x rows=%d direct_calls=%d %s" % (FAKE, len(rows_at_fake), len(calls_to_fake), "PASS" if ok3 else "FAIL"))
add("")
add("=== 7. verdict ===")
ecx_write_at_call_window = [r for r, d, imp in writes_window if r[0] <= WIN_HI and ((d == "ecx") or (r[2] == "pop" and r[3].strip().lower() == "ecx"))]
callee_plain_ret = any(r[2].lower().startswith("ret") and r[3].strip() == "" for r in body_alloc)
cleanup_pop = [r for r in ecx_write_at_call_window if r[2] == "pop" and callee_plain_ret]
return_capture = [r for r in ecx_write_at_call_window if r not in cleanup_pop]
add("callee_plain_ret=%s" % callee_plain_ret)
add("deciding_rows:")
for r in prelude:
    add("  0x%x %s %s" % (r[0], r[2], r[3]))
for r in body_alloc[:12]:
    add("  0x%x %s %s" % (r[0], r[2], r[3]))
for r in window:
    add("  0x%x %s %s" % (r[0], r[2], r[3]))
for r in body_cons[:12]:
    add("  0x%x %s %s" % (r[0], r[2], r[3]))
add("cleanup_pops=" + ",".join("0x%x" % r[0] for r in cleanup_pop) or "cleanup_pops=NONE")
add("return_capture_writes=" + ",".join("0x%x" % r[0] for r in return_capture) or "return_capture_writes=NONE")
add("note: EAX is the cdecl return register; no mov eax->ecx or mov ecx,eax occurs before 0x7cd87a.")
family_1c = bool(rows_at_872) and any(r[2] == "push" and opint(r[3]) == 0x1C for r in rows_at_872)
pointer_to_ecx = bool(return_capture)
size_family = 0x1C in size_classes
allocator_like = size_family and bool(calls_in_alloc) and bool(body_d5f31)
add("cond_family_1c_push=%s cond_size_class_0x1c=%s cond_allocator_like=%s cond_pointer_to_ecx=%s" % (
    family_1c, size_family, allocator_like, pointer_to_ecx))
if family_1c and size_family and allocator_like and pointer_to_ecx:
    add("VERDICT=H1")
else:
    add("VERDICT=H2")
    if not family_1c:
        add("  reason: no 0x1c push evidence")
    if not size_family:
        add("  reason: 0x1c is not in the 0x7d5f31 size-class table")
    if not allocator_like:
        add("  reason: 0x7cd93c body lacks allocator-like behavior")
    if not pointer_to_ecx:
        add("  reason: returned pointer from 0x7cd93c does not reach ECX at 0x7cd87a")
add("note: H1 requires all three conditions; H2 is selected if any condition fails.")
add("note: no runtime values inferred; all evidence is static decoding and raw PE bytes.")

with open(OUT, "w", encoding="ascii", newline="\n") as fh:
    fh.write("\n".join(L) + "\n")
print("wrote " + OUT)
print("physical=%d failures=%d alloc_body=%d cons_body=%d calls_into_alloc=%d window_rows=%d verdict=%s" %
      (physical, failures, len(body_alloc), len(body_cons), len(call_targets_alloc), len(window), L[-2] if len(L) > 1 else "?"))
