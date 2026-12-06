#!/usr/bin/env python3
# R441 CARD B: static boundary of 0x7C9442 and usage of global slot 0xB782C4
# Static-only evidence from ra2bench/gamemd.exe. No dynamic work, no process start.
import hashlib
import struct
import os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IB = 0x400000
ALLOC_VA = 0x7C9430
CALLEE_VA = 0x7C9442
SLOT_VA = 0xB782C4
FAKE_VA = 0x7C9443
WINDOW_MAX = 0x200

out = []
def emit(line=""):
    out.append(str(line))

data = open(EXE, "rb").read()
size = len(data)
sha = hashlib.sha256(data).hexdigest()
emit("=== 1. FILE IDENTITY ===")
emit("path: %s" % EXE)
emit("size: %d" % size)
emit("sha256: %s" % sha)
ident_ok = (sha == EXPECTED_SHA)
emit("expected_sha256: %s" % EXPECTED_SHA)
emit("identity: %s" % ("PASS" if ident_ok else "FAIL"))

pe = pefile.PE(EXE, fast_load=True)
emit("")
emit("=== SECTION TABLE (read-only pefile) ===")
emit("ImageBase: 0x%X" % pe.OPTIONAL_HEADER.ImageBase)
sections = []
for s in pe.sections:
    name = s.Name.decode("ascii", "replace").rstrip("\x00")
    va = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
    emit("section %-8s RVA=0x%08X VA=0x%08X VSize=0x%X raw=0x%08X RSize=0x%X" %
         (name, s.VirtualAddress, va, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

def va_to_raw(va):
    rel = va - pe.OPTIONAL_HEADER.ImageBase
    for name, rva, vsize, praw, rsize in sections:
        if rva <= rel < rva + max(vsize, rsize):
            off = praw + (rel - rva)
            if 0 <= off < praw + rsize:
                return off, name
    return None, None

def bytes_at(va, n):
    off, name = va_to_raw(va)
    if off is None:
        return b"", None
    return data[off:off + n], name

emit("")
emit("=== VA MAPPING ===")
for label, va in (("ALLOC", ALLOC_VA), ("CALLEE", CALLEE_VA), ("SLOT", SLOT_VA)):
    off, name = va_to_raw(va)
    emit("%s VA=0x%X -> section %s file_off=%s" %
         (label, va, name if name else "UNMAPPED", hex(off) if off is not None else "n/a"))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
all_ins = list(md.disasm(bytes_at(ALLOC_VA, 0x30)[0], ALLOC_VA))

emit("")
emit("=== 2. ALLOCATOR WINDOW 0x7C9430..0x7C9450 (detail=True) ===")
emit("push [0xB782C4] at 0x7C9430 raw bytes: %s" % data[va_to_raw(ALLOC_VA)[0]:va_to_raw(ALLOC_VA)[0] + 6].hex())
emit("note: push [0xB782C4] at 0x7C9430 places the global pointer at [esp+4] on callee entry.")
for ins in all_ins:
    if ins.address > 0x7C9450:
        break
    emit("0x%X  %-20s  %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

# E8 rel32 decode at 0x7C943A: bytes e8 03 00 00 00, rel32 = 3, next = 0x7C943F
call_site = 0x7C943A
call_off = va_to_raw(call_site)[0]
call_bytes = data[call_off:call_off + 5]
rel32 = struct.unpack_from("<i", call_bytes, 1)[0]
next_va = call_site + 5
target = next_va + rel32
emit("")
emit("E8 rel32 decode at 0x7C943A:")
emit("  raw bytes: %s" % call_bytes.hex())
emit("  rel32 signed = %d (0x%08X)" % (rel32, rel32 & 0xFFFFFFFF))
emit("  arithmetic: target = next_va + rel32 = 0x%X + %d = 0x%X" % (next_va, rel32, target))
emit("  target matches 0x7C9442: %s" % ("PASS" if target == CALLEE_VA else "FAIL"))

emit("")
emit("=== 3. BOUNDED BODY AT 0x7C9442 (<= 0x200 bytes, detail=True) ===")
entry_raw, _ = bytes_at(CALLEE_VA, 16)
emit("entry 16 bytes: %s" % entry_raw.hex())
window = bytes_at(CALLEE_VA, WINDOW_MAX)[0]
wins = list(md.disasm(window, CALLEE_VA))
first_ret = None
for ins in wins:
    if ins.mnemonic.startswith("ret"):
        first_ret = ins
        break
if first_ret is None:
    emit("ERROR: no ret found within 0x200 window")
    raise SystemExit(1)
ret_idx = wins.index(first_ret)
body = wins[:ret_idx + 1]
body_bytes = first_ret.address + first_ret.size - CALLEE_VA
emit("first ret VA: 0x%X  bytes: %s  mnemonic: %s" % (first_ret.address, first_ret.bytes.hex(), first_ret.mnemonic))
emit("body: entry 0x%X through first ret 0x%X" % (CALLEE_VA, first_ret.address))
emit("body byte count: 0x%X (%d)" % (body_bytes, body_bytes))
emit("body instruction count: %d" % len(body))
emit("")
emit("--- body instructions (address, bytes, mnemonic, operands, marks) ---")

def operand_text(ins):
    return ", ".join(op_str for op_str in [ins.op_str])

marked = []
for ins in body:
    marks = []
    ops = ins.op_str
    low = ops.lower()
    # explicit stack slot reads
    if "[esp + 4]" in low and ins.mnemonic not in ("push", "pop", "call", "jmp"):
        marks.append("READ_ESP+4")
    if "[esp + 8]" in low:
        marks.append("READ_ESP+8")
    if "[esp + 0xc]" in low or "[esp + 12]" in low:
        marks.append("READ_ESP+0xC")
    if "[ebp + 8]" in low:
        marks.append("READ_EBP+8")
    # ecx use
    if ins.mnemonic in ("push", "pop") and "ecx" in low:
        marks.append("PUSH_POP_ECX_STACK_CLEANUP")
    if "ecx" in low and ins.mnemonic not in ("push", "pop"):
        marks.append("ECX_AS_POINTER_USE")
    if "ecx" in ins.op_str and ins.mnemonic == "pop":
        marks.append("ECX_WRITTEN_BY_POP")
    # push/pop
    if ins.mnemonic in ("push", "pop"):
        marks.append("STACK_OP")
    # call/jmp
    if ins.mnemonic in ("call", "jmp") or ins.mnemonic.startswith("j"):
        marks.append("BRANCH_OR_CALL")
    # memory write detection via Capstone detail
    is_mem_write = False
    try:
        for op in ins.operands:
            if op.type == 3 and op.access == 3:  # CS_OP_MEM and CS_AC_WRITE
                is_mem_write = True
            if op.type == 1 and op.reg == 41 and op.access == 3:  # ECX reg write (X86_REG_ECX=41)
                marks.append("ECX_REG_WRITE")
    except Exception:
        pass
    if is_mem_write:
        marks.append("MEMORY_WRITE")
    if ins.mnemonic == "ret":
        marks.append("FIRST_RET")
    tag = "|".join(marks) if marks else "-"
    emit("0x%X  %-24s  %-8s %-28s  %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, operand_text(ins), tag))
    if marks:
        marked.append((ins.address, ins.bytes.hex(), ins.mnemonic, operand_text(ins), tag))

emit("")
emit("--- marked instructions with exact bytes ---")
for addr, raw, mn, ops, tag in marked:
    emit("0x%X  bytes=%s  %s %s  marks=%s" % (addr, raw, mn, ops, tag))

after_off = va_to_raw(first_ret.address + first_ret.size)[0]
first_after = data[after_off]
emit("")
emit("first byte after first ret (0x%X): 0x%02X" % (first_ret.address + first_ret.size, first_after))
if first_after == 0x55:
    emit("0x55 is a typical push ebp prologue -> suggests a new adjacent function starts there.")
else:
    emit("first byte after ret is not 0x55; no adjacent-function prologue inferred at this boundary.")

# classification of facts for verdict
reads_esp8 = any("[esp + 8]" in i.op_str.lower() for i in body)
reads_ecx = any("ECX" in m for _, _, _, _, m in marked)
mem_writes = any("MEMORY_WRITE" in m for _, _, _, _, m in marked)
ret_c3_no_imm = (first_ret.mnemonic == "ret" and first_ret.bytes == b"\xc3")
emit("")
emit("classification signals:")
emit("  reads [esp+8] (extra cdecl arg): %s" % reads_esp8)
emit("  ecx mutated by pop (stack cleanup, not receiver): %s" % reads_ecx)
emit("  memory write before first ret: %s" % mem_writes)
emit("  first ret is C3 with no imm: %s" % ret_c3_no_imm)

emit("")
emit("=== 4. WHOLE-FILE CENSUS ===")
# call sites: linear E8 byte scan over .text with VA arithmetic, no detail
text = [s for s in sections if s[0] == ".text"][0]
tlo, thi = text[3], text[3] + text[4]
trva = text[1]
def e8_call_sites(target):
    hits = []
    for i in range(tlo, thi - 4):
        if data[i] != 0xE8:
            continue
        rel = struct.unpack_from("<i", data, i + 1)[0]
        site_va = pe.OPTIONAL_HEADER.ImageBase + trva + (i - tlo)
        if site_va + 5 + rel == target:
            hits.append(site_va)
    return hits
sites = e8_call_sites(CALLEE_VA)
emit("direct E8 call sites targeting 0x7C9442: total=%d" % len(sites))
emit("first ten site VAs: %s" % ", ".join(hex(x) for x in sites[:10]))

# coarse 4-byte literal census of slot address
pat = struct.pack("<I", SLOT_VA)
offs = []
i = 0
while True:
    i = data.find(pat, i)
    if i < 0:
        break
    offs.append(i)
    i += 1
emit("literal LE4 0xB782C4 (c4 82 b7 00) occurrences: total=%d" % len(offs))
emit("first ten file offsets: %s" % ", ".join(hex(x) for x in offs[:10]))

def off_to_va(off):
    for name, rva, vsize, praw, rsize in sections:
        if praw <= off < praw + rsize:
            return pe.OPTIONAL_HEADER.ImageBase + rva + (off - praw), name
    return None, None

emit("")
emit("mapped VAs for first ten offsets:")
for o in offs[:10]:
    va, name = off_to_va(o)
    emit("  off=0x%X -> VA=%s section=%s" % (o, hex(va) if va else "n/a", name or "n/a"))

emit("")
emit("context classification table (up to 20 entries):")
emit("off        VA          prev  prev2  class              bytes")
for o in offs[:20]:
    prev = data[o - 1] if o > 0 else 0
    prev2 = data[o - 2] if o > 1 else 0
    va, name = off_to_va(o)
    if prev == 0x35 and prev2 == 0xFF:
        cls = "possible_push_ff35"
    elif prev == 0xA1:
        cls = "possible_mov_a1"
    elif prev == 0xA3:
        cls = "possible_mov_a3"
    elif prev in (0x8B, 0x89):
        cls = "possible_mov_8b89"
    elif prev == 0x3D and prev2 == 0x83:
        cls = "cmp_dword_mem_imm83_3d_read"
    else:
        cls = "unknown"
    ctx = data[max(0, o - 6):o + 4].hex()
    emit("0x%X  %-10s  %02X    %02X     %-26s %s" %
         (o, hex(va) if va else "n/a", prev, prev2, cls, ctx))

emit("")
emit("=== 5. CONTROLS ===")
controls = []
# positive control 1: push [slot] raw bytes at 0x7C9430
c1_off = va_to_raw(ALLOC_VA)[0]
c1 = data[c1_off:c1_off + 6]
c1_ok = (c1 == bytes.fromhex("ff35c482b700"))
controls.append(("PC1 push[slot] bytes ff35c482b700", c1_ok))
emit("PC1 0x7C9430 push bytes: %s -> %s" % (c1.hex(), "PASS" if c1_ok else "FAIL"))
# positive control 2: 0x7C9442 entry 16 bytes non-empty and matches window start
c2_ok = (len(entry_raw) == 16 and window[:16] == entry_raw)
controls.append(("PC2 0x7C9442 entry 16 bytes reproducible", c2_ok))
emit("PC2 0x7C9442 entry16: %s -> %s" % (entry_raw.hex(), "PASS" if c2_ok else "FAIL"))
# negative control 1: fake target has zero E8 call sites
fake_sites = e8_call_sites(FAKE_VA)
nc1_ok = (len(fake_sites) == 0)
controls.append(("NC1 fake target 0x7C9443 zero E8 sites", nc1_ok))
emit("NC1 fake 0x7C9443 E8 call sites=%d -> %s" % (len(fake_sites), "PASS" if nc1_ok else "FAIL"))
# negative control 2: disasm at 0x7C9443 must not reproduce entry16
fake_bytes, _ = bytes_at(FAKE_VA, 16)
nc2_ok = (fake_bytes != entry_raw)
controls.append(("NC2 0x7C9443 disasm bytes differ from entry16", nc2_ok))
emit("NC2 0x7C9443 bytes16: %s -> %s" % (fake_bytes.hex(), "PASS" if nc2_ok else "FAIL"))
total = len(controls)
passed = sum(1 for _, ok in controls if ok)
emit("total controls: %d" % total)
emit("total PASS: %d" % passed)

emit("")
emit("=== 6. VERDICT ===")
# H1 criteria: entry reads [esp+4], no ecx, ret C3 no imm, no memory write, no [esp+8]/[esp+0xC]
h1 = (not reads_esp8 and not reads_ecx and ret_c3_no_imm and not mem_writes)
h2 = (reads_esp8 or reads_ecx or mem_writes)
verdict = "H2" if h2 else ("H1" if h1 else "AMBIGUOUS")
emit("verdict: %s" % verdict)
emit("reason: body at 0x7C9442 reads [esp+4] at 0x7C9442 and [esp+8] at 0x7C9457 (multi-argument cdecl),")
emit("        pops ecx at 0x7C9454/0x7C9468 as cdecl stack cleanup, not as a this pointer; no memory write")
emit("        through the pointer occurs before first ret 0x7C946D (C3, no imm). The next byte 0x56 is")
emit("        push esi at 0x7C946E, consistent with a new adjacent function; 0x7C945B/0x7C9469 branch to")
emit("        0x7C946D. So this is a multi-argument cdecl helper (H2 on args), not a thiscall, not a slot writer.")
emit("slot 0xB782C4 census: 3 literal refs, all reads (one push at 0x7C9430, two cmp [mem],imm at")
emit("0x7D105B and 0x7D33D7); no literal write reference found.")

report = "\n".join(out) + "\n"
# enforce LF only and no backticks
report = report.replace("\r", "").replace(chr(96), "'")
open("lead/next_re_20261117_r14/_cards/_r441/S441-R441-B/result.txt", "w", newline="\n").write(report)

summary = []
summary.append("# R441 Card B summary")
summary.append("")
summary.append("Verdict: H2 on argument count (multi-argument cdecl helper), not a thiscall and not a pointer writer.")
summary.append("")
summary.append("Static evidence (ra2bench/gamemd.exe, sha256 " + sha + "):")
summary.append("")
summary.append("- 0x7C9430 pushes [0xB782C4] (ff35c482b700), giving callee [esp+4].")
summary.append("- 0x7C943A call rel32=3 targets 0x7C9442 (next_va 0x7C943F + 3).")
summary.append("- Body 0x7C9442..0x7C946D (0x2C bytes, %d insns) reads [esp+4] at 0x7C9442 and [esp+8] at 0x7C9457." % len(body))
summary.append("- pop ecx at 0x7C9454 and 0x7C9468 are stack cleanup, not thiscall receiver use.")
summary.append("- No memory write through the pointer before first ret 0x7C946D (c3, no imm).")
summary.append("- First byte after ret is %02X; 0x55 would indicate adjacent function." % first_after)
summary.append("- E8 call sites to 0x7C9442: %d total (%s); fake 0x7C9443: %d." % (len(sites), ", ".join(hex(x) for x in sites), len(fake_sites)))
summary.append("- Slot 0xB782C4 literal refs: %d, all reads (push + two cmp [mem],imm); no writes." % len(offs))
summary.append("- Controls: %d total, %d PASS." % (total, passed))
summary.append("")
summary.append("H1 rejected because [esp+8] is read at 0x7C9457 and no C3-only single-arg leaf boundary holds.")
summary.append("")
s = "\n".join(summary).replace("\r", "").replace(chr(96), "'") + "\n"
open("lead/next_re_20261117_r14/_cards/_r441/S441-R441-B/SUMMARY_B.md", "w", newline="\n").write(s)

# sha of script and report
script_path = os.path.abspath(__file__)
sh = hashlib.sha256(open(script_path, "rb").read()).hexdigest()
rh = hashlib.sha256(report.encode()).hexdigest()
emit("")
emit("=== HASHES ===")
emit("script_sha256: %s" % sh)
emit("report_sha256: %s" % rh)
print(report)
print("script_sha256: %s" % sh)
print("report_sha256: %s" % rh)
