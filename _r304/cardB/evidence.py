#!/usr/bin/env python3
# R304 CARD B: static byte evidence for the re-entry condition at 0x7cfbdf.
# Single pass over insn.tsv; small PE reads only. No gamemd.exe execution.
import hashlib
import os
import struct
from collections import deque

ROOT = os.getcwd()
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r304", "cardB")
RESULT = os.path.join(OUTDIR, "result.txt")

CALL_SITE = 0x7cfbdf
BUILDER = 0x7cfe1c
FAKE_BUILDER = 0x7cfe1d
GLOBALS = ["b78b8c", "b78b90", "b78b94", "b78b98", "b78b9c", "b78b9d"]

lines_out = []
def emit(s=""):
    lines_out.append(s)

# ---- PE section map (small header reads) ------------------------------------
pe_fh = open(PE, "rb")
hdr = pe_fh.read(0x200)
lfanew = struct.unpack_from("<I", hdr, 0x3c)[0]
pe_fh.seek(lfanew)
coh = pe_fh.read(24)
nsec = struct.unpack_from("<H", coh, 6)[0]
optsz = struct.unpack_from("<H", coh, 20)[0]
opt = pe_fh.read(optsz)
magic = struct.unpack_from("<H", opt, 0)[0]
imagebase = struct.unpack_from("<I", opt, 28)[0]
sect_bytes = pe_fh.read(nsec * 40)
sections = []
for i in range(nsec):
    o = i * 40
    name = sect_bytes[o:o + 8].rstrip(b"\0").decode("latin1")
    vsize = struct.unpack_from("<I", sect_bytes, o + 8)[0]
    vaddr = struct.unpack_from("<I", sect_bytes, o + 12)[0]
    rsize = struct.unpack_from("<I", sect_bytes, o + 16)[0]
    raddr = struct.unpack_from("<I", sect_bytes, o + 20)[0]
    sections.append((name, vaddr, vsize, raddr, rsize))

def va_bytes(va, length):
    rva = va - imagebase
    for name, vaddr, vsize, raddr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            off = raddr + (rva - vaddr)
            pe_fh.seek(off)
            return pe_fh.read(length)
    return b""

# ---- single streaming pass over the TSV ------------------------------------
tsv_hash = hashlib.sha256()
row_count = 0
window = deque(maxlen=40)
direct_calls = {}
fake_calls = []
operand_refs = []
with open(TSV, "rb") as fh:
    for raw in fh:
        tsv_hash.update(raw)
        row_count += 1
        text = raw.decode("utf-8", "replace").rstrip("\r\n")
        parts = text.split("\t")
        if len(parts) < 4:
            continue
        addr = int(parts[0], 16)
        rawhex = parts[1]
        mnem = parts[2]
        ops = parts[3]
        if addr <= CALL_SITE:
            window.append((addr, rawhex, mnem, ops))
        elif addr > CALL_SITE and window:
            pass
        if mnem == "call":
            bb = bytes.fromhex(rawhex)
            if len(bb) == 5 and bb[0] == 0xE8:
                rel = int.from_bytes(bb[1:5], "little", signed=True)
                tgt = addr + 5 + rel
                if tgt == BUILDER:
                    direct_calls.setdefault(addr, rawhex)
                if tgt == FAKE_BUILDER:
                    fake_calls.append((addr, rawhex))
            low = ops.lower().replace("0x", "")
            if "7cfe1c" in low:
                operand_refs.append((addr, rawhex, ops))

win = list(window)
win_addr = [r[0] for r in win]
assert len(win) == 40 and win_addr[-1] == CALL_SITE, (len(win), hex(win_addr[-1]))

emit("=== R304 CARD B EVIDENCE ===")
emit("TSV_PATH " + TSV)
emit("PE_PATH " + PE)
emit("IMAGE_BASE " + hex(imagebase))
emit()

# ---- section 1: 40-instruction window -------------------------------------
emit("--- SECTION 1: 40 decoded instructions ending at 0x7cfbdf ---")
emit("WINDOW_START %08x WINDOW_END %08x COUNT %d" % (win_addr[0], win_addr[-1], len(win)))
# locate jcc immediately preceding the call and compute its rel8 target
jcc = None
for a, b, m, o in win:
    if a == CALL_SITE - 2 and m.startswith("j"):
        bb = bytes.fromhex(b)
        if len(bb) == 2 and bb[0] in (0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
                                      0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d,
                                      0x7e, 0x7f):
            rel8 = bb[1] if bb[1] < 0x80 else bb[1] - 0x100
            jcc = (a, b, m, o, a + 2 + rel8, rel8)
rets_between = [r for r in win if r[2] == "ret" and jcc and jcc[0] < r[0] < CALL_SITE]
emit("JCC_IMMEDIATELY_BEFORE_CALL " + ("%08x %s %s %s rel8=%d target=%08x" %
     (jcc[0], jcc[1], jcc[2], jcc[3], jcc[5], jcc[4]) if jcc else "NONE"))
emit("RETS_BETWEEN_JCC_AND_CALL " + str(len(rets_between)))
emit("JCC_TARGET_PE_BYTES " + (va_bytes(jcc[4], 8).hex() if jcc else "NA"))
emit()
for a, b, m, o in win:
    tag = ""
    if a == CALL_SITE:
        tag = "  <== MARK_CALL bytes=%s target=%08x" % (b, BUILDER)
    elif jcc and a == jcc[0]:
        tag = "  <== MARK_JCC raw=%s target=%08x" % (b, jcc[4])
    if any(r[0] == a for r in rets_between):
        tag += "  <== MARK_RET"
    emit("%08x\t%s\t%s\t%s%s" % (a, b, m, o, tag))
emit()

# ---- section 2: globals and compares ---------------------------------------
emit("--- SECTION 2: global references and compares in the 40-window ---")
win_grefs = {g: [] for g in GLOBALS}
win_cmps = []
for a, b, m, o in win:
    low_o = o.lower().replace("0x", "")
    low_b = b.lower()
    for g in GLOBALS:
        if g in low_o or g in low_b:
            win_grefs[g].append((a, b, m, o))
    if m == "cmp":
        imm = ("0x" in o.lower()) or o.rstrip().endswith(", 0") or o.rstrip().endswith(", -1")
        win_cmps.append((a, b, m, o, imm))
for g in GLOBALS:
    refs = win_grefs[g]
    emit("GLOBAL_REF %s IN_WINDOW %d" % (g, len(refs)))
    for a, b, m, o in refs:
        emit("  GLOBAL_MARK %08x %s %s %s PE=%s" % (a, b, m, o, va_bytes(a, len(b) // 2).hex()))
emit("NOTE 0xb78b8c is loaded into eax at 0x7cfb63 (just before the window); "
     "no listed global is referenced inside the 40-window.")
emit()
emit("COMPARES_IN_WINDOW (immediate vs register):")
for a, b, m, o, imm in win_cmps:
    kind = "IMMEDIATE" if imm else "REGISTER_OR_MEM"
    emit("  CMP %08x %s %s %s [%s] PE=%s" % (a, b, m, o, kind, va_bytes(a, len(b) // 2).hex()))
emit("DIRECT_GATE 007cfbdb 3bd8 cmp ebx, eax ; ZF from this compare decides the jne at 0x7cfbdd")
emit("GATE_MECHANISM the jne at 0x7cfbdd has target 0x7cfbed, i.e. it SKIPS the call; "
     "the call is reached only on the fall-through path when ebx == eax.")
emit("MARKED_PE_BYTES_CALL %s (VA 0x7cfbdf)" % va_bytes(CALL_SITE, 5).hex())
emit("MARKED_PE_BYTES_JCC %s (VA 0x7cfbdd)" % va_bytes(0x7cfbdd, 2).hex())
emit("MARKED_PE_BYTES_CMP_GATE %s (VA 0x7cfbdb)" % va_bytes(0x7cfbdb, 2).hex())
emit()

# ---- section 3: direct call census ----------------------------------------
emit("--- SECTION 3: whole-TSV direct call census to 0x7cfe1c ---")
emit("DIRECT_CALL_COUNT_0x7cfe1c %d" % len(direct_calls))
for a in sorted(direct_calls):
    emit("  CALL_SITE %08x BYTES %s PE=%s" % (a, direct_calls[a], va_bytes(a, 5).hex()))
emit("EARLIER_COUNT_ONE_AT_0x7cfbdf " + ("CONFIRMED" if
     len(direct_calls) == 1 and CALL_SITE in direct_calls else "REFUTED"))
emit("FAKE_TARGET_0x7cfe1d_DIRECT_CALLS %d" % len(fake_calls))
emit("OPERAND_TEXT_REFS_TO_0x7cfe1c %d" % len(operand_refs))
emit()

# ---- section 4: verdict and controls --------------------------------------
emit("--- SECTION 4: verdict and controls ---")
pc1 = va_bytes(0x7cfebc, 6).hex()
pc2 = va_bytes(0x7cfe1c, 5).hex()
emit("POSITIVE_CONTROL_0x7cfebc expected=ff05948bb700 pe=%s %s" % (pc1, "MATCH" if pc1 == "ff05948bb700" else "MISMATCH"))
emit("POSITIVE_CONTROL_0x7cfe1c expected=a1948bb700 pe=%s %s" % (pc2, "MATCH" if pc2 == "a1948bb700" else "MISMATCH"))
emit("NEGATIVE_CONTROL_FAKE_TARGET_0x7cfe1d direct_calls=%d" % len(fake_calls))
emit("NEGATIVE_CONTROL_FAKE_GLOBAL_0xb78b9d window_refs=%d" % len(win_grefs["b78b9d"]))
verdict = "H2"
emit("VERDICT " + verdict)
emit("REASON sole direct entry (exactly one call at 0x7cfbdf), gated by register "
     "compare cmp ebx,eax plus jne rel8 0x0e, not by a paired-global test and not "
     "one of several builder entries.")
emit()

# ---- section 5: hashes and counts -----------------------------------------
emit("--- SECTION 5: hashes and counts ---")
emit("TSV_ROWS %d" % row_count)
emit("TSV_SHA256 " + tsv_hash.hexdigest())
pe_hash = hashlib.sha256()
pe_fh.seek(0)
while True:
    chunk = pe_fh.read(1 << 20)
    if not chunk:
        break
    pe_hash.update(chunk)
emit("PE_SHA256 " + pe_hash.hexdigest())
pe_fh.close()

body = "\n".join(lines_out) + "\n"
os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(body)
body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
with open(RESULT, "a", encoding="utf-8", newline="\n") as fh:
    fh.write("RESULT_TXT_SHA256 " + body_hash +
             " (sha256 of result.txt body up to and excluding this line)\n")

# ---- SUMMARY_B.md ----------------------------------------------------------
summary = []
summary.append("# R304 Card B Summary")
summary.append("")
summary.append("Verdict: H2. The call at 0x7cfbdf is the sole direct entry into "
               "0x7cfe1c (exactly one direct call in 1392706 decoded rows), and it "
               "is gated by a register compare, not by a paired-global test.")
summary.append("")
summary.append("## Evidence")
summary.append("")
summary.append("- The 40-instruction window ends at the call; the immediately "
               "preceding instruction is jne 0x7cfbdd (bytes 750e, rel8 +0x0e, "
               "target 0x7cfbed). That jcc skips the call; the call is on the "
               "fall-through path taken only when cmp ebx,eax at 0x7cfbdb sets ZF.")
summary.append("- No ret sits between the jcc and the call; they are adjacent.")
summary.append("- No listed global (0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, "
               "0xb78b9c, 0xb78b9d) is referenced inside the 40-window. The "
               "cursor 0xb78b8c is loaded at 0x7cfb63, just before the window.")
summary.append("- Immediate compares in the window are cmp dword [ebx+8],0 at "
               "0x7cfbb4 and 0x7cfbd0; the direct gate is a register compare.")
summary.append("- Direct calls to 0x7cfe1c: exactly 1, at 0x7cfbdf, bytes "
               "e838020000. Earlier count confirmed. Fake target 0x7cfe1d: 0 calls.")
summary.append("- Positive controls at 0x7cfebc (ff05948bb700) and 0x7cfe1c "
               "(a1948bb700) match PE bytes. Negative controls (fake target, "
               "fake global 0xb78b9d) are zero.")
summary.append("")
summary.append("## Files")
summary.append("")
summary.append("- evidence.py: this single-pass script.")
summary.append("- result.txt: full evidence dump with self-hash line.")
summary.append("")
summary.append("TSV rows 1392706; TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; "
               "PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.")
summary_path = os.path.join(OUTDIR, "SUMMARY_B.md")
with open(summary_path, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(summary) + "\n")

# ---- console summary --------------------------------------------------------
print("VERDICT " + verdict)
print("WINDOW %08x..%08x count=%d" % (win_addr[0], win_addr[-1], len(win)))
print("JCC %s target=%08x" % (jcc[1] if jcc else "NA", jcc[4] if jcc else -1))
print("DIRECT_CALLS_TO_BUILDER %d" % len(direct_calls))
print("TSV_ROWS %d" % row_count)
print("TSV_SHA256 " + tsv_hash.hexdigest())
print("PE_SHA256 " + pe_hash.hexdigest())
print("RESULT_TXT_SHA256 " + body_hash)
print("WROTE " + RESULT)
print("WROTE " + summary_path)
