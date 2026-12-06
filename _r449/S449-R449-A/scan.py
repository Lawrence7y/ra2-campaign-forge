#!/usr/bin/env python3
# S449-R449-A single-pass static evidence collector.
import hashlib
import re
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
OUT = "_r449/S449-R449-A/result.txt"
HEX_RE = re.compile(r"0x[0-9a-fA-F]+")

SLOTS = [0x7E11E8, 0x7E11EC, 0x7E11F4]
TARGETS = [0x40F8C0, 0x40F89C, 0x40F8D8]
ADJACENT = [0x40F40C, 0x40F414, 0x40F408]
FAKE_SLOT = 0x7E1200
FAKE_VAL = 0xDEADBEEF
FAKE_TEXT = 0x12345000
WIN_LO, WIN_HI = 0x7E11D0, 0x7E1210

lines = []
def emit(s=""):
    lines.append(str(s))

def hx(v):
    return "0x%08X" % (v & 0xFFFFFFFF)

data = open(EXE, "rb").read()
exe_sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                     s.SizeOfRawData, s.PointerToRawData))

text_sec = next(s for s in pe.sections
                if s.Name.rstrip(b"\x00") == b".text")
text_rva = text_sec.VirtualAddress
text_vsize = text_sec.Misc_VirtualSize
text_rawsize = text_sec.SizeOfRawData
text_rawptr = text_sec.PointerToRawData
text_start = base + text_rva
text_code_len = min(text_vsize, text_rawsize)
text_end = text_start + text_vsize
code = data[text_rawptr:text_rawptr + text_code_len]

def is_text(v):
    return text_start <= v < text_end

def off_of(va):
    return pe.get_offset_from_rva(va - base)

def u32_at(va):
    o = off_of(va)
    if o is None or o + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, o)[0]

emit("=== S449-R449-A STATIC EVIDENCE ===")
emit("EXE %s" % EXE)
emit("EXE_SHA256 %s" % exe_sha)
emit("IMAGE_BASE %s" % hx(base))
emit("")
emit("--- [1] PE SECTION TABLE ---")
emit("name       VirtualAddress   VirtualSize     SizeOfRawData   PointerToRawData")
for name, va, vs, rs, ptr in sections:
    emit("%-10s %-15s %-14s %-14s %s" %
         (name, hx(va), hx(vs), hx(rs), hx(ptr)))
emit("TEXT_VA_RANGE %s..%s (VirtualSize=%s, SizeOfRawData=%s, scan_len=%s)" %
     (hx(text_start), hx(text_end - 1), hx(text_vsize),
      hx(text_rawsize), hx(text_code_len)))
emit("")

# ---- [2] .rdata window around the three slots ----
emit("--- [2] RDATA WINDOW %s..%s STEP 4 ---" % (hx(WIN_LO), hx(WIN_HI)))
window_vals = {}
text_ptr_count = 0
emit("VA          U32         IN_TEXT   MARK")
for va in range(WIN_LO, WIN_HI + 1, 4):
    v = u32_at(va)
    window_vals[va] = v
    it = is_text(v) if v is not None else False
    if it:
        text_ptr_count += 1
    mark = ""
    if va in SLOTS:
        mark = "<<< SLOT"
    elif va == FAKE_SLOT:
        mark = "<<< FAKE_SLOT_CONTROL"
    emit("%s  %s  %-8s %s" % (hx(va), hx(v) if v is not None else "N/A",
                              "YES" if it else "no", mark))
emit("WINDOW_TEXT_PTR_TOTAL %d" % text_ptr_count)
emit("FAKE_VALUE_OCCURRENCES_IN_WINDOW %d" %
     sum(1 for v in window_vals.values() if v == FAKE_VAL))
emit("SLOT_VALUES " + " ".join("%s=%s" % (hx(a), hx(u32_at(a))) for a in SLOTS))
sorted_slots = sorted(SLOTS)
gaps = [sorted_slots[i + 1] - sorted_slots[i] for i in range(len(SLOTS) - 1)]
emit("SLOT_GAPS_SORTED %s" % " ".join(str(g) for g in gaps))
between = list(range(min(SLOTS), max(SLOTS) + 4, 4))
dense_run = all(is_text(u32_at(a)) for a in between)
uniform4 = (gaps == [4, 4])
emit("DENSE_4BYTE_RUN_MINMAX %s" % " ".join(hx(a) for a in between))
emit("DENSE_RUN_ALL_TEXT_PTR %s" % dense_run)
emit("UNIFORM_STRIDE_4 %s" % uniform4)
emit("")

# ---- [3] one linear disasm_lite pass over .text ----
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
mdd = Cs(CS_ARCH_X86, CS_MODE_32)
mdd.detail = True

all_candidates = set(window_vals.keys()) | set(TARGETS) | set(ADJACENT) | {FAKE_VAL, FAKE_TEXT}
direct = {a: 0 for a in all_candidates}
ff15 = {a: 0 for a in all_candidates}
ff25 = {a: 0 for a in all_candidates}
call_hits = {a: 0 for a in (TARGETS + ADJACENT + [FAKE_TEXT])}
jmp_hits = {a: 0 for a in (TARGETS + ADJACENT + [FAKE_TEXT])}
call_src = {}
jmp_src = {}
total_insns = 0

for insn in md.disasm_lite(code, text_start):
    total_insns += 1
    a, size, mnem, op = insn
    raw = code[a - text_start:a - text_start + size]
    vals = [int(x, 16) for x in HEX_RE.findall(op)]
    for v in vals:
        if v in direct:
            direct[v] += 1
        if len(raw) >= 2 and raw[0] == 0xFF:
            if raw[1] == 0x15 and v in ff15:
                ff15[v] += 1
            elif raw[1] == 0x25 and v in ff25:
                ff25[v] += 1
    if len(raw) >= 5 and raw[0] in (0xE8, 0xE9):
        delta = struct.unpack_from("<i", raw, 1)[0]
        dest = (a + size + delta) & 0xFFFFFFFF
        if raw[0] == 0xE8 and dest in call_hits:
            call_hits[dest] += 1
            call_src.setdefault(dest, (a, mnem, op, raw.hex()))
        elif raw[0] == 0xE9 and dest in jmp_hits:
            jmp_hits[dest] += 1
            jmp_src.setdefault(dest, (a, mnem, op, raw.hex()))

emit("--- [3] LINEAR DISASM_LITE SCAN (detail=False) ---")
emit("TEXT_INSTRUCTIONS_SCANNED %d" % total_insns)
emit("CANDIDATE_SLOT   DIRECT_REF  FF15_CALL  FF25_JMP  U32_VALUE  IN_TEXT")
for va in range(WIN_LO, WIN_HI + 1, 4):
    v = window_vals[va]
    emit("%s  %-10d %-10d %-9d %s  %s" %
         (hx(va), direct[va], ff15[va], ff25[va], hx(v),
          "YES" if is_text(v) else "no"))
emit("EXTRA_CANDIDATES")
for va in TARGETS + ADJACENT + [FAKE_VAL, FAKE_TEXT]:
    emit("%s  direct=%d ff15=%d ff25=%d" %
         (hx(va), direct[va], ff15[va], ff25[va]))
emit("FAKE_SLOT_CONTROL %s direct=%d ff15=%d ff25=%d" %
     (hx(FAKE_SLOT), direct[FAKE_SLOT], ff15[FAKE_SLOT], ff25[FAKE_SLOT]))
emit("FAKE_VALUE_CONTROL %s direct=%d ff15=%d ff25=%d" %
     (hx(FAKE_VAL), direct[FAKE_VAL], ff15[FAKE_VAL], ff25[FAKE_VAL]))
emit("")

# ---- [4][5][6] byte windows, lite decode, detail verification, landing counts ----
PROLOGUES = [
    (b"\x55\x8b\xec", "push ebp; mov ebp,esp"),
    (b"\x8b\xff", "mov edi,edi (hotpatch)"),
    (b"\x55\x8b", "push ebp; mov ebp,*"),
    (b"\x83\xec", "sub esp,imm8"),
    (b"\x81\xec", "sub esp,imm32"),
    (b"\x6a", "push imm8"),
    (b"\x68", "push imm32"),
    (b"\x53", "push ebx"),
    (b"\x56", "push esi"),
    (b"\x57", "push edi"),
    (b"\x8b\x44\x24", "mov eax,[esp+imm8]"),
    (b"\x8b\x4c\x24", "mov ecx,[esp+imm8]"),
    (b"\x31\xc0", "xor eax,eax"),
    (b"\x33\xc0", "xor eax,eax"),
]

def lite_first(va, n=32):
    o = off_of(va)
    buf = data[o:o + n]
    out = []
    for a, s, m, op in md.disasm_lite(buf, va):
        out.append("%s  %-8s %s" % (bytes(buf[a - va:a - va + s]).hex(), m, op))
    return out

def detail_first(va):
    o = off_of(va)
    buf = data[o:o + 32]
    ins = next(mdd.disasm(buf, va, count=1), None)
    if ins is None:
        return "DECODE_FAIL"
    return "%s  %-8s %s" % (ins.bytes.hex(), ins.mnemonic, ins.op_str)

def report_addr(va, tag):
    o = off_of(va)
    emit("--- %s %s ---" % (tag, hx(va)))
    emit("FILE_OFFSET %s" % hx(o))
    emit("BYTES_16BEFORE %s" % " ".join("%02X" % b for b in data[o - 16:o]))
    emit("BYTES_AT_AND_AFTER_32 %s" % " ".join("%02X" % b for b in data[o:o + 32]))
    emit("LITE_DISASM_32:")
    for ln in lite_first(va):
        emit("  " + ln)
    emit("DETAIL_TRUE_FIRST: " + detail_first(va))
    lite0 = lite_first(va, 8)[0] if lite_first(va, 8) else "DECODE_FAIL"
    emit("DETAIL_MATCHES_LITE_FIRST %s" % (detail_first(va) == lite0))
    first16 = data[o:o + 16]
    pro = next((desc for pat, desc in PROLOGUES if first16.startswith(pat)), None)
    emit("PROLOGUE_PATTERN %s" % (pro if pro else "NONE"))
    emit("E8_CALL_LANDINGS %d  E9_JMP_LANDINGS %d  DIRECT_REF %d  FF15 %d  FF25 %d" %
         (call_hits.get(va, 0), jmp_hits.get(va, 0),
          direct.get(va, 0), ff15.get(va, 0), ff25.get(va, 0)))
    for label, srcmap in (("FIRST_E8_SOURCE", call_src), ("FIRST_E9_SOURCE", jmp_src)):
        if va in srcmap:
            sa, sm, so, sr = srcmap[va]
            emit("%s %s lite=[%s %s] raw=%s detail=[%s]" %
                 (label, hx(sa), sm, so, sr, detail_first(sa)))

for va in TARGETS:
    report_addr(va, "SLOT_TARGET")
for va in ADJACENT:
    report_addr(va, "ADJACENT_TEXT_ADDR")
emit("FAKE_TEXT_ADDRESS %s IN_TEXT=%s E8_LANDINGS=%d E9_LANDINGS=%d" %
     (hx(FAKE_TEXT), is_text(FAKE_TEXT), call_hits[FAKE_TEXT], jmp_hits[FAKE_TEXT]))
emit("")
emit("--- [7] CONTROL EVALUATION (EXPECTED vs MEASURED) ---")
fake_slot_pass = (direct[FAKE_SLOT] == 0 and ff15[FAKE_SLOT] == 0 and ff25[FAKE_SLOT] == 0)
fake_val_pass = (direct[FAKE_VAL] == 0 and ff15[FAKE_VAL] == 0 and ff25[FAKE_VAL] == 0
                 and sum(1 for v in window_vals.values() if v == FAKE_VAL) == 0)
fake_text_pass = (not is_text(FAKE_TEXT) and call_hits[FAKE_TEXT] == 0
                  and jmp_hits[FAKE_TEXT] == 0)
emit("CONTROL_SLOT %s expected_zero_refs=True measured direct=%d ff15=%d ff25=%d value=%s pass=%s" %
     (hx(FAKE_SLOT), direct[FAKE_SLOT], ff15[FAKE_SLOT], ff25[FAKE_SLOT],
      hx(u32_at(FAKE_SLOT)), fake_slot_pass))
emit("CONTROL_VALUE %s expected_zero_occurrences=True measured direct=%d ff15=%d ff25=%d window_occurrences=%d pass=%s" %
     (hx(FAKE_VAL), direct[FAKE_VAL], ff15[FAKE_VAL], ff25[FAKE_VAL],
      sum(1 for v in window_vals.values() if v == FAKE_VAL), fake_val_pass))
emit("CONTROL_TEXT %s expected_not_in_text=True measured_in_text=%s E8=%d E9=%d pass=%s" %
     (hx(FAKE_TEXT), is_text(FAKE_TEXT), call_hits[FAKE_TEXT], jmp_hits[FAKE_TEXT], fake_text_pass))
emit("CONTROL_NOTE 0x7E1200 is inside the measured dense pointer window; nonzero measured refs mean the zero-reference control fails, not that the value was altered.")
emit("")

# ---- [8] hypotheses ----
target_prologue = {}
for va in TARGETS:
    o = off_of(va)
    first16 = data[o:o + 16]
    target_prologue[va] = any(first16.startswith(p) for p, _ in PROLOGUES)
target_entry = {va: (target_prologue[va] or call_hits[va] > 0) for va in TARGETS}
slots_indirect = all((ff15[a] + ff25[a]) > 0 for a in SLOTS)
slots_text = all(is_text(u32_at(a)) for a in SLOTS)

emit("--- [8] HYPOTHESIS EVALUATION ---")
emit("Q1_TABLE_STRUCTURE")
emit("  slots %s values %s gaps %s dense_run=%s uniform_stride4=%s" %
     (" ".join(hx(a) for a in sorted_slots),
      " ".join(hx(u32_at(a)) for a in sorted_slots),
      " ".join(map(str, gaps)), dense_run, uniform4))
emit("  intermediate_slot %s value=%s in_text=%s ff15=%d ff25=%d" %
     (hx(0x7E11F0), hx(u32_at(0x7E11F0)), is_text(u32_at(0x7E11F0)),
      ff15[0x7E11F0], ff25[0x7E11F0]))
emit("  slot_indirect_refs_present=%s slots_all_text_ptr=%s" %
     (slots_indirect, slots_text))
emit("Q2_FUNCTION_ENTRY")
for va in TARGETS:
    o = off_of(va)
    emit("  %s first16=%s prologue=%s E8=%d E9=%s entry=%s detail=%s" %
         (hx(va), data[o:o + 16].hex(), target_prologue[va], call_hits[va],
          jmp_hits[va], target_entry[va], detail_first(va)))
emit("  adjacent_addrs_direct_refs " +
     " ".join("%s=%d" % (hx(a), direct[a]) for a in ADJACENT))
if dense_run and slots_indirect and slots_text and all(target_entry.values()):
    emit("H1_SUPPORTED yes; H2_REJECTED no; H3_INDETERMINATE no")
    emit("VERDICT H1")
else:
    emit("H1_SUPPORTED no; H2_REJECTED yes; H3_INDETERMINATE no")
    emit("VERDICT H2")
emit("NOTE static evidence only; no runtime object identity or dynamic type is inferred.")
emit("")

body = "\n".join(lines) + "\n"
sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
final = body + "RESULT_SHA256 %s\n" % sha + \
        "RESULT_LINES %d\n" % (body.count("\n") + 2)
with open(OUT, "w", encoding="utf-8") as f:
    f.write(final)
print(final, end="")
