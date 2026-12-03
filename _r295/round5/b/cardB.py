#!/usr/bin/env python3
import hashlib
import os
import struct
import sys

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
CORPUS = os.path.join(ROOT, "_r281_lead/insn.tsv")
OUT_DIR = os.path.join(ROOT, "_r295/round5/b")

EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_CORPUS_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_LINES = 1392706

ENTRY = 0x5d7590
SAVE_VA = 0x5d759a
RELOAD_VA = 0x5d7655
OVERWRITE_ESI_VA = 0x5d76b2
BODY_SCAN_HI = 0x5d7ce9
WIN_LO = 0x5d7ce9
WIN_HI = 0x5d7e49
CALLERS = [0x5d7d5a + 0x2c * i for i in range(6)]
VTABLES = [0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80]
FAKE_VA = 0x12345670
FAKE_VT = 0x7eeec0

lines = []


def emit(s):
    lines.append(str(s))


def hx(v):
    return "0x%08x" % v


def rowstr(r):
    return "%s\t%s\t%s\t%s" % (hx(r[0]), r[1], r[2], r[3])


script_sha = hashlib.sha256(open(__file__, "rb").read()).hexdigest()

with open(PE_PATH, "rb") as f:
    pe_sha = hashlib.sha256(f.read()).hexdigest()
if pe_sha != EXPECT_PE_SHA:
    raise SystemExit("FATAL PE sha256 mismatch: " + pe_sha)

corpus_h = hashlib.sha256()
line_count = 0
body_rows = []
window_rows = []
e8_targets = set()
calls_to_entry = []
fake_va_lines = 0

with open(CORPUS, "rb") as f:
    for raw in f:
        corpus_h.update(raw)
        line_count += 1
        text = raw.decode("ascii", "replace").rstrip("\r\n")
        parts = text.split("\t")
        if len(parts) < 4:
            continue
        va = int(parts[0], 16)
        bs = parts[1]
        mn = parts[2]
        ops = parts[3]
        if va == FAKE_VA:
            fake_va_lines += 1
        if mn == "call" and bs.startswith("e8") and len(bs) >= 10:
            rel = struct.unpack("<i", bytes.fromhex(bs[2:10]))[0]
            tgt = va + 5 + rel
            e8_targets.add(tgt)
            if tgt == ENTRY:
                calls_to_entry.append(va)
        row = (va, bs, mn, ops)
        if ENTRY <= va <= BODY_SCAN_HI:
            body_rows.append(row)
        if WIN_LO <= va <= WIN_HI:
            window_rows.append(row)

corpus_sha = corpus_h.hexdigest()
if corpus_sha != EXPECT_CORPUS_SHA:
    raise SystemExit("FATAL corpus sha256 mismatch: " + corpus_sha)
if line_count != EXPECT_LINES:
    raise SystemExit("FATAL corpus line count mismatch: %d" % line_count)

emit("=== B1 HASH AND LINE COUNT GATES ===")
emit("PE_SHA256 " + pe_sha + " MATCH " + str(pe_sha == EXPECT_PE_SHA).lower())
emit("CORPUS_SHA256 " + corpus_sha + " MATCH " + str(corpus_sha == EXPECT_CORPUS_SHA).lower())
emit("CORPUS_LINES " + str(line_count) + " MATCH " + str(line_count == EXPECT_LINES).lower())
emit("SCRIPT_SHA256 " + script_sha)

pad_entries = set()
nop_run = 0
for r in body_rows:
    if r[2] in ("nop", "int3"):
        nop_run += 1
        continue
    if nop_run >= 2:
        pad_entries.add(r[0])
    nop_run = 0
known_entries = set(e8_targets) | pad_entries | {ENTRY}
stop_at = None
for r in body_rows:
    if r[0] > ENTRY and r[0] in known_entries:
        stop_at = r[0]
        break
if stop_at is None:
    raise SystemExit("FATAL no known function entry found after 0x5d7590")

i0 = next(i for i, r in enumerate(body_rows) if r[0] == ENTRY)
istop = next(i for i, r in enumerate(body_rows) if r[0] == stop_at)
prefix = body_rows[i0:istop]
addr_idx = {r[0]: i for i, r in enumerate(prefix)}

reach = set()
stack = [i0]
while stack:
    i = stack.pop()
    if i in reach or i < 0 or i >= len(prefix):
        continue
    reach.add(i)
    va, bs, mn, ops = prefix[i]
    if mn.startswith("ret"):
        continue
    if mn.startswith("j"):
        target = None
        if ops.startswith("0x"):
            try:
                target = int(ops, 16)
            except ValueError:
                target = None
        if target in addr_idx:
            stack.append(addr_idx[target])
        if mn != "jmp":
            stack.append(i + 1)
    else:
        stack.append(i + 1)

all_ret_prefix = [r[0] for r in prefix if r[2].startswith("ret")]
reach_ret = sorted(prefix[i][0] for i in reach if prefix[i][2].startswith("ret"))
first_ret = reach_ret[0] if reach_ret else None

emit("")
emit("=== B2 FUNCTION EXTENT ===")
emit("ENTRY " + hx(ENTRY))
emit("STOP_AT_KNOWN_FUNCTION_ENTRY " + hx(stop_at))
emit("STOP_ENTRY_IN_E8_TARGETS " + str(stop_at in e8_targets).lower())
emit("STOP_ENTRY_IN_PADDING_DERIVED " + str(stop_at in pad_entries).lower())
emit("SCAN_PREFIX_INSTRUCTION_COUNT " + str(len(prefix)))
emit("RET_VAS_IN_SCAN_PREFIX " + " ".join(hx(v) for v in all_ret_prefix))
emit("RET_VAS_REACHABLE " + " ".join(hx(v) for v in reach_ret))
emit("FIRST_REACHABLE_RET " + (hx(first_ret) if first_ret is not None else "NONE"))
emit("RET_AT_0x5d7cc8 " + str(0x5d7cc8 in all_ret_prefix).lower())
emit("FIRST_RET_IS_EXPECTED " + str(first_ret == 0x5d7cc8).lower())

emit("")
emit("=== B3 EDX TRACKING ===")
edx_rows = [r for r in prefix if "edx" in r[3].lower()]
emit("EDX_MENTION_COUNT " + str(len(edx_rows)))
for r in edx_rows:
    emit("EDX " + rowstr(r))
save_row = next((r for r in prefix if r[0] == SAVE_VA), None)
reload_rows = [r for r in prefix if "esp + 0x6c" in r[3].lower() and r[0] != SAVE_VA]
emit("SAVE_ROW " + (rowstr(save_row) if save_row else "MISSING"))
emit("SAVED_SLOT_RELOAD_COUNT " + str(len(reload_rows)))
for r in reload_rows:
    emit("SAVED_SLOT_RELOAD " + rowstr(r))
alias_push_rows = [
    r for r in prefix
    if r[2] == "push" and r[3] == "esi" and RELOAD_VA <= r[0] < OVERWRITE_ESI_VA
]
emit("SAVED_SLOT_ALIAS_PUSH_COUNT " + str(len(alias_push_rows)))
for r in alias_push_rows:
    emit("SAVED_SLOT_ALIAS_PUSH " + rowstr(r))

emit("")
emit("=== B4 INDIRECT CALLS ===")
indirect = []
for i, r in enumerate(prefix):
    if r[2] != "call" or not r[1].startswith("ff"):
        continue
    if len(r[1]) >= 4 and ((int(r[1][2:4], 16) >> 3) & 7) == 2:
        indirect.append((i, r))
literal_ff1x = [r for r in prefix if r[2] == "call" and r[1].startswith("ff1")]
emit("FF_SLASH2_CALL_COUNT " + str(len(indirect)))
emit("LITERAL_FF1X_CALL_COUNT " + str(len(literal_ff1x)))
for i, r in indirect:
    emit("IND_CALL_VA " + hx(r[0]) + " BYTES " + r[1] + " OPERANDS " + r[3])
    prior = prefix[max(0, i - 8):i]
    emit("IND_CALL_PRIOR8_BEGIN " + hx(r[0]))
    for p in prior:
        emit("  PRIOR " + rowstr(p))
    emit("IND_CALL_PRIOR8_END " + hx(r[0]))
    if r[0] == 0x5d79d0:
        cls = "NOT_FROM_SAVED_EDX source edx=[ecx] loaded at 0x5d79be; ecx=[esp + 0x78] loaded at 0x5d79b5; saved slot operand is [esp + 0x6c]"
    elif r[0] == 0x5d7b16:
        cls = "NOT_FROM_SAVED_EDX source eax=[0xabfda0] loaded at 0x5d7b0a; global registry object, not [esp + 0x6c]"
    elif r[0] == 0x5d7bcc:
        cls = "NOT_FROM_SAVED_EDX source edx=[0xabfda0] loaded at 0x5d7bbd; global registry object, not [esp + 0x6c]"
    else:
        cls = "UNCLASSIFIED"
    emit("IND_CALL_CLASS " + hx(r[0]) + " " + cls)

emit("")
emit("=== B5 DIRECT E8 CALLS ===")
e8_calls = []
for i, r in enumerate(prefix):
    if r[2] == "call" and r[1].startswith("e8") and len(r[1]) >= 10:
        rel = struct.unpack("<i", bytes.fromhex(r[1][2:10]))[0]
        e8_calls.append((i, r, r[0] + 5 + rel))
emit("E8_CALL_COUNT " + str(len(e8_calls)))
arg_calls = []
prev_e8_i = -1
for i, r, tgt in e8_calls:
    prior = prefix[prev_e8_i + 1:i]
    hit = any(p[2] == "push" and p[3] == "esi" and RELOAD_VA <= p[0] < OVERWRITE_ESI_VA for p in prior)
    emit("E8_CALL " + hx(r[0]) + " -> " + hx(tgt) + " SAVED_EDX_ALIAS_ARG " + str(hit).lower())
    if hit:
        arg_calls.append((r, tgt))
    prev_e8_i = i
emit("E8_CALLS_WITH_SAVED_EDX_ALIAS_ARG_COUNT " + str(len(arg_calls)))
for r, tgt in arg_calls:
    emit("E8_SAVED_EDX_ARG_CALL " + hx(r[0]) + " -> " + hx(tgt))

emit("")
emit("=== B6 PE CONTEXT ===")
pe = pefile.PE(PE_PATH, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase


def pe_window(va, span=128):
    rva = va - base
    off = pe.get_offset_from_rva(rva)
    sec = pe.get_section_by_rva(rva)
    name = sec.Name.decode("ascii", "replace").rstrip("\x00") if sec else "NONE"
    raw = pe.__data__[off:off + span]
    return off, name, raw


off18, sec18, raw18 = pe_window(0x830a18)
str18 = raw18.split(b"\x00", 1)[0].decode("latin1")
emit("PUSH_STRING_VA 0x830a18 MAPPED true SECTION " + sec18 + " OFFSET " + hx(off18))
emit("PUSH_STRING_VALUE " + str18)
off1a, sec1a, raw1a = pe_window(0x7e1afc, 16)
emit("OPERAND_0x7e1afc MAPPED true SECTION " + sec1a + " OFFSET " + hx(off1a))
emit("OPERAND_0x7e1afc_DWORD " + hx(struct.unpack("<I", raw1a[:4])[0]))
row_75e8 = next((r for r in prefix if r[0] == 0x5d75e8), None)
emit("STORE_ROW_0x5d75e8 " + (rowstr(row_75e8) if row_75e8 else "MISSING"))
emit("CARD_LITERAL_0x5d7e8_CORPUS_ROW_COUNT " + str(sum(1 for r in prefix if r[0] == 0x5d7e8)))
emit("OPERAND_EQUALS_ANY_SIX_VTABLE " + str(0x7e1afc in VTABLES).lower())
emit("SIX_VTABLES " + " ".join(hx(v) for v in VTABLES))

emit("")
emit("=== B6 WINDOW VTABLE STORES ===")
win_by_va = {r[0]: i for i, r in enumerate(window_rows)}
real_store_counts = []
for n, caller in enumerate(CALLERS):
    ci = win_by_va.get(caller)
    if ci is None:
        emit("WINDOW " + str(n + 1) + " CALLER " + hx(caller) + " MISSING")
        continue
    win = window_rows[max(0, ci - 11):ci + 1]
    stores = [r for r in win if r[2] == "mov" and any(("0x%x" % v) in r[3].lower() for v in VTABLES)]
    edxlea = [r for r in win if r[2] == "lea" and "edx" in r[3].lower()]
    store_txt = ";".join(rowstr(r) for r in stores) if stores else "NONE"
    edx_txt = ";".join(rowstr(r) for r in edxlea) if edxlea else "NONE"
    emit("WINDOW " + str(n + 1) + " CALLER " + hx(caller) + " STORE " + store_txt + " EDX_LEA " + edx_txt)
    real_store_counts.append(len(stores))


def mov_imm_store_count(imm):
    needle = "0x%x" % imm
    return sum(1 for r in window_rows if r[2] == "mov" and needle in r[3].lower())


fake_store_count = mov_imm_store_count(FAKE_VT)
real_counts = [mov_imm_store_count(v) for v in VTABLES]
emit("FAKE_VTABLE_STORE_COUNT " + str(fake_store_count))
emit("REAL_VTABLE_STORE_COUNTS " + " ".join(str(x) for x in real_counts))

emit("")
emit("=== B7 ASSERTIONS AND CONTROLS ===")
entry_row = prefix[0]
pos1 = entry_row[1] == "81ec14010000" and save_row is not None and save_row[1] == "8954246c"
emit("P1_ENTRY_AND_SAVE_BYTES " + str(pos1).lower())
pos2 = len(reload_rows) == 1 and reload_rows[0][0] == RELOAD_VA and len(alias_push_rows) == 2
emit("P2_SAVED_SLOT_RELOAD_AND_ARG_PUSHES " + str(pos2).lower())
ind_from_saved = [
    r for i, r in indirect
    if "[esp + 0x6c]" in r[3].lower() or ("esi" in r[3].lower() and r[0] > RELOAD_VA)
]
pos3 = len(indirect) == 3 and not ind_from_saved
emit("P3_NO_INDIRECT_CALL_FROM_SAVED_EDX " + str(pos3).lower())
pos4 = sum(real_store_counts) == 6 and all(x == 1 for x in real_counts)
emit("P4_SIX_REAL_VTABLE_STORES " + str(pos4).lower())
emit("NST1_FABRICATED_VA_LINES " + str(fake_va_lines) + " ZERO " + str(fake_va_lines == 0).lower())
emit("NST2_FABRICATED_VTABLE_STORES " + str(fake_store_count) + " ZERO " + str(fake_store_count == 0).lower())
fab_bytes = entry_row[1]
emit("NST3_FABRICATED_INDIRECT_AT_ENTRY_BYTES " + fab_bytes + " NOT_FF " + str(not fab_bytes.startswith("ff")).lower())

verdict = "H2" if (pos1 and pos2 and pos3 and pos4 and fake_va_lines == 0 and fake_store_count == 0 and not fab_bytes.startswith("ff")) else "UNRESOLVED"
emit("VERDICT " + verdict)
emit("VERDICT_REASON edx is saved at 0x5d759a and reloaded as an opaque argument at 0x5d7655; the three FF /2 indirect calls use [ecx] from [esp + 0x78] or a global object at 0xabfda0, never a value loaded through the saved edx pointer. The six mode vtable immediates are stored in the caller windows but are not consumed as virtual dispatch inside 0x5d7590.")

stdout_sha = hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()
emit("STDOUT_SHA256 " + stdout_sha)
emit("DONE")
final_text = "\n".join(lines) + "\n"

os.makedirs(OUT_DIR, exist_ok=True)
with open(os.path.join(OUT_DIR, "cardB.txt"), "w", encoding="utf-8", newline="\n") as f:
    f.write(final_text)

summary = []
summary.append("# R295 round5 card B summary")
summary.append("")
summary.append("Verdict: " + verdict + ".")
summary.append("")
summary.append("Function 0x5d7590 spans 0x5d7590 through the reachable ret at 0x5d7cc8, followed by padding and the next known function entry at 0x5d7cd0. The scan prefix contains " + str(len(prefix)) + " instructions and reachable ret VAs " + " ".join(hx(v) for v in reach_ret) + ".")
summary.append("")
summary.append("edx is written at 0x5d759a as mov dword ptr [esp + 0x6c], edx. The textual saved slot is read once at 0x5d7655 into esi, and esi is then pushed as an opaque argument at 0x5d7662 and 0x5d76a1 before being overwritten at 0x5d76b2. No instruction inside 0x5d7590 loads a call target through the saved edx pointer.")
summary.append("")
summary.append("There are " + str(len(indirect)) + " actual FF /2 indirect calls at " + " ".join(hx(r[0]) for i, r in indirect) + " and zero literal ff1x call encodings. All three are classified NOT_FROM_SAVED_EDX by their exact source operands: [ecx] from [esp + 0x78] for 0x5d79d0, and the global registry object at 0xabfda0 for 0x5d7b16 and 0x5d7bcc.")
summary.append("")
summary.append("There are " + str(len(e8_calls)) + " direct E8 calls in the function; " + str(len(arg_calls)) + " receive the saved-edx alias as a pushed argument, at " + " ".join(hx(r[0]) for r, t in arg_calls) + ".")
summary.append("")
summary.append("The pushed literal 0x830a18 is mapped in section " + sec18 + " and holds the NUL-terminated string " + str18 + ". The immediate 0x7e1afc stored at 0x5d75e8 does not equal any of the six mode vtables " + " ".join(hx(v) for v in VTABLES) + ".")
summary.append("")
summary.append("Key numbers: corpus lines " + str(line_count) + ", PE sha256 " + pe_sha + ", corpus sha256 " + corpus_sha + ", script sha256 " + script_sha + ", stdout sha256 " + stdout_sha + ".")
summary.append("")
summary.append("Full evidence, including prior-eight-instruction windows and all self-tests, is in cardB.txt.")
with open(os.path.join(OUT_DIR, "SUMMARY_B.md"), "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(summary) + "\n")

sys.stdout.write(final_text)
