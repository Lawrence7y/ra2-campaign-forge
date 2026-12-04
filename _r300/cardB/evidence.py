#!/usr/bin/env python3
# S305-R37-B single-pass static evidence collector.
# One streaming TSV pass plus bounded PE reads. Output: result.txt only.
import os
import re
import hashlib

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OD = BASE + "/_r300/cardB"
OUT = OD + "/result.txt"

G_REAL = ["0xb78bc0", "0xb78bbc"]
G_FAKE = ["0xb78bc1", "0xb78bbd"]
ENTRIES = [0x7d107d, 0x7d0f45, 0x7cf6b1, 0x7cf77f, 0x7c970c]
TARGETS = [0x7d107d, 0x7d0f45]
BACKENDS = [0x7cf6b1, 0x7cf77f]

WRITE_MN = set("mov movzx movsx add sub and or xor inc dec neg not shl shr sal sar rol ror xchg imul pop cmpxchg bts btr btc adc sbb".split())
READ_MN = set("cmp test push".split())


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cpat(g):
    return re.compile(re.escape(g) + r"(?![0-9a-fA-F])", re.I)


pats = {g: cpat(g) for g in G_REAL + G_FAKE}


def classify(mn, ops, g):
    if not pats[g].search(ops):
        return None
    if re.search(r"\[\s*" + re.escape(g) + r"\s*\]", ops, re.I):
        if mn in READ_MN:
            return "READ"
        first = ops.split(",", 1)[0]
        if pats[g].search(first) and mn in WRITE_MN:
            return "WRITE"
        return "READ"
    if mn in ("lea", "mov", "movzx", "movsx"):
        return "ADDRESS_LOAD"
    return "IMMEDIATE_REF"


L = []


def emit(s=""):
    L.append(str(s))


# ---------------- single streaming TSV pass ----------------
bodies = {e: [] for e in ENTRIES}
done = {e: False for e in ENTRIES}
hits = []
fake_hits = {g: [] for g in G_FAKE}
row_count = 0
window = []

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for lineno, line in enumerate(f, 1):
        line = line.rstrip("\n").rstrip("\r")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        addr_s, bstr, mn, ops = parts[0], parts[1], parts[2], parts[3]
        row_count += 1
        try:
            a = int(addr_s, 16)
        except ValueError:
            continue
        row = (lineno, addr_s, bstr, mn, ops)
        window.append(row)
        if len(window) > 400:
            del window[0]

        cls = []
        for g in G_REAL:
            c = classify(mn, ops, g)
            if c:
                cls.append((g, c))
        for g in G_FAKE:
            if pats[g].search(ops):
                fake_hits[g].append(row)
        if cls:
            hits.append((lineno, addr_s, bstr, mn, ops, cls))

        for e in ENTRIES:
            if not done[e] and a >= e:
                bodies[e].append(row)
                if mn.lower().startswith("ret") or len(bodies[e]) >= 256:
                    done[e] = True


def enclosing_body(addr):
    best = None
    best_rows = None
    for e in ENTRIES:
        rows = bodies[e]
        if rows:
            s = int(rows[0][1], 16)
            en = int(rows[-1][1], 16)
            if s <= addr <= en:
                if best is None or e > best:
                    best = e
                    best_rows = rows
    return best, best_rows


def window_first8(addr):
    start = None
    for r in reversed(window):
        ra = int(r[1], 16)
        if ra < addr and r[3].lower().startswith("ret"):
            start = ra
            break
    cand = [r for r in window if (start is None or int(r[1], 16) > start) and int(r[1], 16) <= addr]
    return cand[-8:]


def out_edges(rows):
    e8, e9, iat, subesp, pushimm = [], [], [], [], []
    for (ln, a, bs, mn, ops) in rows:
        low = mn.lower()
        bs = bs.lower()
        try:
            va = int(a, 16)
        except ValueError:
            continue
        if low == "call" and bs.startswith("e8") and len(bs) >= 10:
            rel = int.from_bytes(bytes.fromhex(bs[2:10]), "little", signed=True)
            e8.append((a, hex(va + 5 + rel), ops))
        elif low == "jmp" and bs.startswith("e9") and len(bs) >= 10:
            rel = int.from_bytes(bytes.fromhex(bs[2:10]), "little", signed=True)
            e9.append((a, hex(va + 5 + rel), ops))
        if low == "call" and bs.startswith("ff15") and len(bs) >= 10:
            slot = int.from_bytes(bytes.fromhex(bs[2:10]), "little")
            iat.append((a, hex(slot), ops))
        if low == "sub" and "esp" in ops.lower():
            subesp.append((a, bs, mn, ops))
        if low == "push" and re.match(r"^0x[0-9a-f]+$", ops.strip(), re.I):
            pushimm.append((a, bs, mn, ops))
    return e8, e9, iat, subesp, pushimm


# ---------------- PE reads (bounded) ----------------
import pefile

pe = pefile.PE(PE)
image_base = pe.OPTIONAL_HEADER.ImageBase
iatmap = {}
for dll in pe.DIRECTORY_ENTRY_IMPORT:
    dn = dll.dll.decode("ascii", "replace") if dll.dll else "unknown_dll"
    for imp in dll.imports:
        nm = imp.name.decode("ascii", "replace") if imp.name else "ordinal_" + str(imp.ordinal)
        iatmap[imp.address] = dn + "!" + nm


def va2off(va):
    for s in pe.sections:
        sv = s.VirtualAddress
        span = max(s.SizeOfRawData, s.Misc_VirtualSize)
        if sv <= va < sv + span:
            return s.PointerToRawData + (va - sv)
    return None


anchors = []
with open(PE, "rb") as pf:
    for e in ENTRIES:
        rva = e - image_base
        off = va2off(rva)
        if off is None:
            anchors.append((hex(e), "NO_FILE_OFFSET", ""))
        else:
            pf.seek(off)
            anchors.append((hex(e), hex(off), pf.read(16).hex()))

# ---------------- emit ----------------
emit("S305-R37-B EVIDENCE RESULT")
emit("METHOD single streaming TSV pass plus bounded PE byte reads; no runtime execution")
emit("")
emit("=== SECTION 0 METADATA ===")
emit("PE_PATH=" + PE)
emit("PE_SHA256=" + sha(PE))
emit("TSV_PATH=" + TSV)
emit("TSV_SHA256=" + sha(TSV))
emit("TSV_ROWS=" + str(row_count))
emit("PE_IMAGE_BASE=" + hex(image_base))
emit("BODY_CAP=256 instructions, strict first-ret termination")
emit("")

emit("=== SECTION 1 ALL GLOBAL OPERAND HITS ===")
emit("columns: line | addr | bytes | mnemonic | operands | classification | enclosing_body")
for (ln, a, bs, mn, ops, cls) in hits:
    enc, _ = enclosing_body(int(a, 16))
    cs = ",".join(g + ":" + c for g, c in cls)
    emit(str(ln) + " | " + a + " | " + bs + " | " + mn + " | " + ops + " | " + cs + " | " + (hex(enc) if enc else "none"))
emit("TOTAL_GLOBAL_HIT_ROWS=" + str(len(hits)))
for g in G_REAL:
    n = sum(1 for h in hits for gg, c in h[5] if gg == g)
    emit("HITS_" + g + "=" + str(n))
for g in G_FAKE:
    emit("FAKE_HITS_" + g + "=" + str(len(fake_hits[g])))
emit("")

emit("=== SECTION 2 STRICT BODIES OF THE TWO CALLEES ===")
stats = {}
for e in TARGETS + BACKENDS + [0x7c970c]:
    rows = bodies[e]
    e8, e9, iat, subesp, pushimm = out_edges(rows)
    stats[e] = dict(rows=rows, e8=e8, e9=e9, iat=iat, subesp=subesp, pushimm=pushimm)
    emit("--- BODY " + hex(e) + " rows=" + str(len(rows)) + " ---")
    if e in TARGETS:
        for r in rows:
            emit("  " + r[1] + " | " + r[2] + " | " + r[3] + " | " + r[4])
    else:
        emit("  (rows omitted for control bodies; summary only)")
    emit("  E8_OUT_EDGES=" + str(len(e8)))
    for x in e8:
        emit("    " + x[0] + " -> " + x[1] + " | " + x[2])
    emit("  E9_OUT_EDGES=" + str(len(e9)))
    for x in e9:
        emit("    " + x[0] + " -> " + x[1] + " | " + x[2])
    emit("  IAT_INDIRECT_CALLS=" + str(len(iat)))
    for x in iat:
        emit("    " + x[0] + " slot=" + x[1] + " | " + x[2])
    emit("  SUB_ESP_PATTERNS=" + str(len(subesp)))
    for x in subesp:
        emit("    " + x[0] + " | " + x[1] + " | " + x[2] + " | " + x[3])
    emit("  PUSH_IMMEDIATE_PATTERNS=" + str(len(pushimm)))
    for x in pushimm[:20]:
        emit("    " + x[0] + " | " + x[1] + " | " + x[2] + " | " + x[3])
    wg = {}
    for r in rows:
        for g in G_REAL:
            if classify(r[3], r[4], g) == "WRITE":
                wg[g] = wg.get(g, 0) + 1
    emit("  ABSOLUTE_WRITES_TO_GLOBALS=" + str(wg))
    emit("")

emit("=== SECTION 3 IAT RESOLUTION ===")
for e in TARGETS:
    emit("body " + hex(e))
    for x in stats[e]["iat"]:
        bs = x[2]
        m = re.search(r"\[\s*(0x[0-9a-fA-F]+)\s*\]", bs)
        if m:
            slot = int(m.group(1), 16)
        emit("  " + x[0] + " slot=" + hex(slot) + " -> " + iatmap.get(slot, "UNRESOLVED"))
emit("HEAP_OR_MEMORY_IMPORTS_IN_PE=")
for n in sorted(set(iatmap.values())):
    if re.search(r"Heap(Alloc|Free|Create|Destroy|ReAlloc|Size|Validate)|GetProcessHeap|VirtualAlloc|VirtualFree|GlobalAlloc|GlobalFree|LocalAlloc|LocalFree", n, re.I):
        emit("  " + n)
emit("")

emit("=== SECTION 4 DISTINCT GLOBAL WRITERS ===")
writers = {}
for h in hits:
    ln, a, bs, mn, ops, cls = h
    for g, c in cls:
        if c == "WRITE":
            writers.setdefault(a, []).append((g, bs, mn, ops, ln))
emit("DISTINCT_WRITER_COUNT=" + str(len(writers)))
for a in sorted(writers, key=lambda x: int(x, 16)):
    enc, rows = enclosing_body(int(a, 16))
    emit("writer " + a + " writes=" + str(writers[a]) + " enclosing_body=" + (hex(enc) if enc else "none"))
    if rows:
        emit("  first8 of enclosing body:")
        for r in rows[:8]:
            emit("    " + r[1] + " | " + r[2] + " | " + r[3] + " | " + r[4])
    else:
        emit("  first8 window-derived (approx):")
        for r in window_first8(int(a, 16)):
            emit("    " + r[1] + " | " + r[2] + " | " + r[3] + " | " + r[4])
emit("")

emit("=== SECTION 5 TARGET-CALLEE WRITER CHECK ===")
for e in TARGETS:
    rows = bodies[e]
    inside = [a for a in writers if rows and int(rows[0][1], 16) <= int(a, 16) <= int(rows[-1][1], 16)]
    emit(hex(e) + " contains_global_writer_addresses=" + str(inside))
    gset = set()
    for a in inside:
        for g, bs, mn, ops, ln in writers[a]:
            gset.add(g)
    emit(hex(e) + " distinct_globals_written=" + str(sorted(gset)))
for e in BACKENDS:
    rows = bodies[e]
    wg = {}
    for r in rows:
        for g in G_REAL:
            if classify(r[3], r[4], g) == "WRITE":
                wg[g] = wg.get(g, 0) + 1
    emit(hex(e) + " global_writes=" + str(wg))
emit("")

emit("=== SECTION 6 POSITIVE AND NEGATIVE CONTROLS ===")
for e in TARGETS:
    emit("entry_decodes_" + hex(e) + "=" + str(len(bodies[e]) > 0) + " first_row=" + (bodies[e][0][1] + " " + bodies[e][0][2] + " " + bodies[e][0][3] + " " + bodies[e][0][4] if bodies[e] else "NONE"))
for g in G_REAL:
    n = sum(1 for h in hits for gg, c in h[5] if gg == g)
    emit("real_global_present_" + g + "=" + str(n > 0))
for g in G_FAKE:
    emit("fake_global_absent_" + g + "=" + str(len(fake_hits[g]) == 0))
emit("PE_HASH_RECHECK=" + sha(PE))
emit("TSV_HASH_RECHECK=" + sha(TSV))
emit("ROW_COUNT_RECHECK=" + str(row_count))
emit("")

emit("=== SECTION 7 PE BYTE ANCHORS ===")
for a, off, hx in anchors:
    emit(a + " file_offset=" + off + " bytes16=" + hx)
emit("")

emit("=== SECTION 8 VERDICT ===")


def writes_both(e):
    gset = set()
    for r in bodies[e]:
        for g in G_REAL:
            if classify(r[3], r[4], g) == "WRITE":
                gset.add(g)
    return len(gset) >= 2


t1 = writes_both(0x7d107d)
t2 = writes_both(0x7d0f45)
verdict = "H1" if (t1 and t2) else "H2"
emit("WRITES_BOTH_7d107d=" + str(t1))
emit("WRITES_BOTH_7d0f45=" + str(t2))
emit("VERDICT=" + verdict)
if verdict == "H2":
    emit("REASON neither strict callee body writes both globals; all absolute writes to the two globals occur in other bodies")
else:
    emit("REASON both strict callee bodies contain absolute writes to both globals")
emit("NO_RUNTIME_VALUE_OR_OBJECT_IDENTITY_CLAIMED=1")
emit("")

text = "\n".join(L) + "\n"
cr_count = text.count("\r")
BT = chr(96)
bt_count = text.count(BT)
emit("RESULT_CR_COUNT=" + str(cr_count))
emit("RESULT_BACKTICK_COUNT=" + str(bt_count))
final = "\n".join(L) + "\n"
final_cr = final.count("\r")
final_bt = final.count(BT)
if final_cr or final_bt:
    final = final.replace("\r", "").replace(BT, "'")
with open(OUT, "w", newline="\n", encoding="utf-8") as f:
    f.write(final)

print("VERDICT=" + verdict)
print("HITS=" + str(len(hits)) + " WRITERS=" + str(len(writers)) + " ROWS=" + str(row_count))
print("CR=" + str(final_cr) + " BACKTICK=" + str(final_bt) + " OUT=" + OUT)
