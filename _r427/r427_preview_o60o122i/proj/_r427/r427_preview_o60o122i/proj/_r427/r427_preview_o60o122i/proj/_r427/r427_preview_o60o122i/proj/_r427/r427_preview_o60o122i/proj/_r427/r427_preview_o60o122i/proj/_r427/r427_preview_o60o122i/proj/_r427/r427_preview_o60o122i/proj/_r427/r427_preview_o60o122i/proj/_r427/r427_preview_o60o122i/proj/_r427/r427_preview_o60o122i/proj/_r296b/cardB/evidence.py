#!/usr/bin/env python3
import hashlib
import os
import re
import struct
from collections import deque

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r296b/cardB"
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")

TARGET = 0x7cfb03
NEG_ADDR = 0x7cfb04
WINDOW = 24
KEEP = 32

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_ROWS = 1392706
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_IMAGEBASE = 0x400000

REG_RE = re.compile(
    r"^(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp|al|bl|cl|dl|ah|bh|ch|dh)$",
    re.IGNORECASE,
)

NO_DEST_MN = {
    "cmp", "test", "push", "ret", "retn", "leave", "nop", "hlt", "int", "int3", "ud2",
    "jmp", "je", "jne", "jz", "jnz", "ja", "jae", "jnb", "jb", "jbe", "jna", "jg", "jge",
    "jl", "jle", "jo", "jno", "js", "jns", "jp", "jnp", "jpe", "jpo", "jc", "jnc",
    "loop", "loope", "loopne", "loopz", "loopnz", "jecxz", "jcxz",
}
ONE_OP_DEST_MN = {"pop", "inc", "dec", "neg", "not", "mul", "imul", "div", "idiv"}
TWO_OP_SOURCE_MN = {
    "mov", "movzx", "movsx", "movsxd", "lea", "add", "sub", "and", "or", "xor",
    "shl", "shr", "sar", "rol", "ror", "adc", "sbb", "imul", "cmp", "test", "push",
    "xchg", "bt", "bts", "btr", "btc",
}

prev_digest = b""


def chain(payload):
    global prev_digest
    h = hashlib.sha256()
    h.update(prev_digest)
    h.update(payload.encode("utf-8"))
    h.update(b"\n")
    prev_digest = h.digest()
    return prev_digest.hex() + " | " + payload


def parse_line(raw):
    s = raw.decode("ascii", "replace")
    if s.endswith("\n"):
        s = s[:-1]
    if s.endswith("\r"):
        s = s[:-1]
    f = s.split("\t")
    if len(f) != 4:
        return None
    try:
        addr = int(f[0], 16)
    except ValueError:
        return None
    return {"addr": addr, "addr_s": f[0], "rawbytes": f[1], "mn": f[2].lower(), "ops": f[3], "line": s}


def is_call(mn):
    return mn == "call" or mn.startswith("call") or mn == "callf"


def operands_of(ops):
    return [p.strip() for p in ops.split(",") if p.strip()]


def writes_register(row, reg):
    mn = row["mn"]
    parts = operands_of(row["ops"])
    if not parts:
        return False
    if is_call(mn) or mn in NO_DEST_MN or mn.startswith("j"):
        return False
    if mn == "xchg":
        return any(p == reg for p in parts)
    if mn in ONE_OP_DEST_MN and len(parts) == 1:
        return parts[0] == reg
    return parts[0] == reg


def source_operand(row):
    mn = row["mn"]
    parts = operands_of(row["ops"])
    if not parts:
        return None
    if mn in TWO_OP_SOURCE_MN:
        return parts[1] if len(parts) > 1 else parts[0]
    if mn in ONE_OP_DEST_MN:
        return parts[0]
    return parts[1] if len(parts) > 1 else parts[0]


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


out = []

# one streaming pass over the TSV, hashing bytes while reading
tsv_hasher = hashlib.sha256()
dq = deque(maxlen=KEEP)
row_count = 0
target_row = None
target_line_no = None
before = []
target_row_count = 0
neg_row_count = 0

with open(TSV, "rb") as tf:
    for line_no, raw in enumerate(tf, 1):
        tsv_hasher.update(raw)
        row_count += 1
        r = parse_line(raw)
        if r is None:
            continue
        addr = r["addr"]
        if addr == NEG_ADDR:
            neg_row_count += 1
        if addr == TARGET:
            target_row_count += 1
            if target_row is None:
                target_row = r
                target_line_no = line_no
                before = list(dq)[-WINDOW:]
        dq.append(r)

tsv_sha = tsv_hasher.hexdigest()

# PE: bounded structural seeks, then one chunked integrity hash
sections = []
pf = open(PE, "rb")
pf.seek(0)
pe_hasher = hashlib.sha256()
while True:
    chunk = pf.read(1 << 20)
    if not chunk:
        break
    pe_hasher.update(chunk)
pe_sha = pe_hasher.hexdigest()

pf.seek(0x3C)
lfanew = u32(pf.read(4), 0)
pf.seek(lfanew)
coff = pf.read(24)
nsec = u16(coff, 6)
size_opt = u16(coff, 20)
pf.seek(lfanew + 24)
opt = pf.read(size_opt)
magic = u16(opt, 0)
imagebase = u32(opt, 28) if magic == 0x10B else u32(opt, 24)
sect_off = lfanew + 24 + size_opt
for i in range(nsec):
    pf.seek(sect_off + i * 40)
    sh = pf.read(40)
    vsize = u32(sh, 8)
    vaddr = u32(sh, 12)
    rawsz = u32(sh, 16)
    rawptr = u32(sh, 20)
    sections.append((vaddr, max(vsize, rawsz), rawptr, rawsz))

def va_to_off(va):
    rva = va - imagebase
    for vaddr, span, rawptr, rawsz in sections:
        if vaddr <= rva < vaddr + span:
            return rawptr + (rva - vaddr)
    raise KeyError("unmapped VA 0x%x" % va)

def read16(va):
    off = va_to_off(va)
    pf.seek(off)
    b = pf.read(16)
    if len(b) != 16:
        raise RuntimeError("short read at VA 0x%x" % va)
    return off, b.hex()

# target parsing
src = source_operand(target_row) if target_row else None
src_reg = src if (src is not None and REG_RE.match(src)) else None
src_is_mem = src is not None and "[" in src
mnemonic = target_row["mn"] if target_row else ""
ops = target_row["ops"] if target_row else ""

marked = []
for idx, r in enumerate(before):
    if src_reg is not None and writes_register(r, src_reg):
        marked.append({
            "row": r,
            "idx": idx,
            "byte_dist": TARGET - r["addr"],
            "line_dist": target_line_no - (target_line_no - WINDOW + idx),
        })

nearest_call = None
for idx in range(len(before) - 1, -1, -1):
    r = before[idx]
    if is_call(r["mn"]):
        nearest_call = {"row": r, "idx": idx, "byte_dist": TARGET - r["addr"]}
        break

pe_reads = []
pe_reads.append(("TARGET", TARGET, read16(TARGET)))
for m in marked:
    pe_reads.append(("SRCWRITE", m["row"]["addr"], read16(m["row"]["addr"])))
pe_reads.append(("NEGATIVE_CONTROL", NEG_ADDR, read16(NEG_ADDR)))
pf.close()

verdict = "H2" if (len(marked) >= 2 or src_is_mem or src_reg is None) else "H1"

# transcript
emit = out.append
emit(chain("R296B_CARDB_TRANSCRIPT_BEGIN"))
emit(chain("CHAIN_RULE = sha256(prev_digest_bytes + payload_utf8 + LF); prev starts empty; printed as hexdigest SPACE PIPE SPACE payload"))
emit(chain("TSV_PATH = " + TSV))
emit(chain("TSV_SHA256_OBSERVED = " + tsv_sha))
emit(chain("TSV_SHA256_EXPECTED = " + EXPECTED_TSV_SHA))
emit(chain("TSV_SHA256_MATCH = " + str(tsv_sha == EXPECTED_TSV_SHA)))
emit(chain("TSV_ROWS_OBSERVED = " + str(row_count)))
emit(chain("TSV_ROWS_EXPECTED = " + str(EXPECTED_ROWS)))
emit(chain("TSV_ROWS_MATCH = " + str(row_count == EXPECTED_ROWS)))
emit(chain("PE_PATH = " + PE))
emit(chain("PE_SHA256_OBSERVED = " + pe_sha))
emit(chain("PE_SHA256_EXPECTED = " + EXPECTED_PE_SHA))
emit(chain("PE_SHA256_MATCH = " + str(pe_sha == EXPECTED_PE_SHA)))
emit(chain("PE_IMAGEBASE_OBSERVED = 0x%x" % imagebase))
emit(chain("PE_IMAGEBASE_EXPECTED = 0x%x" % EXPECTED_IMAGEBASE))
emit(chain("PE_IMAGEBASE_MATCH = " + str(imagebase == EXPECTED_IMAGEBASE)))
pos_ok = target_row is not None and "[0xb78b90]" in target_row["ops"]
emit(chain("POSITIVE_CONTROL_7CFB03_OPERAND_SUBSTRING = " + ("PASS" if pos_ok else "FAIL")))
neg_ok = neg_row_count == 0
emit(chain("NEGATIVE_CONTROL_7CFB04_ROW_COUNT = " + str(neg_row_count)))
emit(chain("NEGATIVE_CONTROL_7CFB04 = " + ("PASS" if neg_ok else "FAIL")))
emit(chain("TARGET_ROW_COUNT = " + str(target_row_count)))
emit(chain("TARGET_RAW_LINE = " + (target_row["line"] if target_row else "NONE")))
emit(chain("TARGET_MNEMONIC = " + mnemonic))
emit(chain("TARGET_OPERANDS = " + ops))
emit(chain("TARGET_SOURCE_OPERAND = " + str(src)))
emit(chain("TARGET_SOURCE_IS_REGISTER = " + str(src_reg is not None)))
emit(chain("TARGET_SOURCE_IS_MEMORY = " + str(src_is_mem)))
emit(chain("SOURCE_REGISTER = " + str(src_reg)))
emit(chain("WINDOW_ROW_COUNT = " + str(len(before))))
emit(chain("WINDOW_FIRST_ADDR = 0x%x" % before[0]["addr"]))
emit(chain("WINDOW_LAST_ADDR = 0x%x" % before[-1]["addr"]))

for idx, r in enumerate(before):
    is_src = src_reg is not None and writes_register(r, src_reg)
    byte_dist = TARGET - r["addr"]
    emit(chain(
        "PRE IDX=%d ADDR=0x%x BYTES=%s MN=%s OPS=%s SRC_REG_WRITE=%s BYTE_DIST_FROM_TARGET=%d ROW_DIST_FROM_TARGET=%d"
        % (idx, r["addr"], r["rawbytes"], r["mn"], r["ops"], is_src, byte_dist, WINDOW - idx)
    ))

emit(chain("SOURCE_REGISTER_WRITE_COUNT = " + str(len(marked))))
for m in marked:
    r = m["row"]
    emit(chain(
        "SRCWRITE ADDR=0x%x BYTES=%s MN=%s OPS=%s BYTE_DIST_FROM_TARGET=%d ROW_DIST_FROM_TARGET=%d"
        % (r["addr"], r["rawbytes"], r["mn"], r["ops"], m["byte_dist"], WINDOW - m["idx"])
    ))

if nearest_call is not None:
    r = nearest_call["row"]
    emit(chain(
        "NEAREST_CALL ADDR=0x%x BYTES=%s TARGET=%s BYTE_DIST_FROM_TARGET=%d ROW_DIST_FROM_TARGET=%d"
        % (r["addr"], r["rawbytes"], operands_of(r["ops"])[0], nearest_call["byte_dist"], WINDOW - nearest_call["idx"])
    ))
else:
    emit(chain("NEAREST_CALL = NONE"))

for kind, va, (off, hexbytes) in pe_reads:
    emit(chain("PE_READ16 KIND=%s ADDR=0x%x FILE_OFFSET=0x%x HEX=%s" % (kind, va, off, hexbytes)))

emit(chain("VERDICT = " + verdict))
emit(chain("VERDICT_BASIS = source_register_write_count=%d source_is_memory=%s" % (len(marked), src_is_mem)))
emit(chain("R296B_CARDB_TRANSCRIPT_END"))

sys_stdout = "\n".join(out) + "\n"
import sys
sys.stdout.write(sys_stdout)

# plain text summary, no backticks, LF only
s = []
s.append("R296b Card B Summary")
s.append("")
s.append("Write at 0x7cfb03: " + (mnemonic + " " + ops if target_row else "NONE"))
s.append("Source operand: " + str(src) + ((" (register " + src_reg + ")") if src_reg else (" (memory/expression)" if src_is_mem else " (unknown)")))
s.append("")
s.append("Source-register writes to " + str(src_reg) + " in the 24-row window:")
if marked:
    for m in marked:
        r = m["row"]
        s.append("- 0x%x  %s  %s  %s  byte_dist=%d" % (r["addr"], r["rawbytes"], r["mn"], r["ops"], m["byte_dist"]))
else:
    s.append("- NONE")
s.append("")
if nearest_call is not None:
    r = nearest_call["row"]
    s.append("Nearest preceding call: 0x%x  %s  call %s  byte_dist=%d" % (r["addr"], r["rawbytes"], operands_of(r["ops"])[0], nearest_call["byte_dist"]))
else:
    s.append("Nearest preceding call: NONE")
s.append("")
s.append("Control: positive operand substring [0xb78b90] = " + ("PASS" if pos_ok else "FAIL"))
s.append("Control: fabricated address 0x7cfb04 row count = %d (%s)" % (neg_row_count, "PASS" if neg_ok else "FAIL"))
s.append("")
s.append("Verdict: " + verdict)
if verdict == "H2":
    s.append("Reason: multiple instructions in the window write the source register " + str(src_reg) + ", so the value stored at 0x7cfb03 is not attributable to a single explicit instruction. The row at 0x7cfb00 also reloads eax from the stack slot at [ebp + 8] and is reached by conditional branches from 0x7cfa1b and 0x7cfa92 as well as fallthrough; the unconditional jump at 0x7cfafe targets 0x7cfb03 directly, so that reloaded value is not on the direct-jump path. On the direct path the value is the eax computed at 0x7cfab2 through 0x7cfac5 and possibly adjusted by the branch at 0x7cfaed and the subtraction at 0x7cfaef. The nearest call is reported above and its return is overwritten before the write.")
else:
    s.append("Reason: exactly one instruction in the window writes the source register and no varying memory source was found.")

with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(s) + "\n")
