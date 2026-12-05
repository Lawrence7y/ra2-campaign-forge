import hashlib
import os
import re
import struct
import bisect

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PEF = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r344/cardA/result.txt"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
BASE = 0x400000
TARGET = 0x7d02be
ANCHOR2 = 0x7d02c5
FAKES = (0x7d02bf, 0x7d02c6)
GLOBAL_ADDRS = (0xb78b90, 0xb78b88, 0xb78b98)
CRT_NAMES = ("getcommandlinea", "getcommandlinew", "heapcreate", "heapalloc",
             "heapfree", "exitprocess", "getmodulehandlea", "getstartupinfoa",
             "setunhandledexceptionfilter", "getversion", "getversionexa",
             "getenvironmentstrings", "getenvironmentvariablea")
REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "ax", "bx",
        "cx", "dx", "si", "di", "bp", "sp", "al", "bl", "cl", "dl", "ah",
        "bh", "ch", "dh", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
        "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
HEX_RE = re.compile(r"0[xX]([0-9a-fA-F]{1,8})(?![0-9a-fA-F])")
LEA_DIR_RE = re.compile(r"^8d(?:05|0d|15|1d|25|2d|35|3d)be02d000$")
LEA_SIB_RE = re.compile(r"^8d(?:04|0c|14|1c|24|2c|34|3c)25be02d000$")

L = []


def out(s):
    L.append(str(s))


def hx(v):
    return "0x%x" % v


def classify(mnem, ops, g):
    parts = [p.strip() for p in ops.split(",")]
    idx = None
    for i, p in enumerate(parts):
        for h in HEX_RE.findall(p):
            if int(h, 16) == g:
                idx = i
                break
        if idx is not None:
            break
    mem = "[" in parts[idx] if idx is not None else False
    if mnem == "lea":
        return "address_lea"
    if mnem in ("call", "jmp", "lcall", "ljmp") or (mnem.startswith("j") and mnem not in ("jecxz", "jcxz")):
        return "control_target"
    if mnem in ("cmp", "test", "push", "bt"):
        return "read"
    if mnem in ("mov", "movzx", "movsx", "movsxd", "pop", "xchg"):
        return "write" if (idx == 0 and mem) else "read"
    if mnem in ("add", "sub", "and", "or", "xor", "inc", "dec", "neg", "not",
                "imul", "shl", "shr", "sar", "rol", "ror", "adc", "sbb",
                "xadd", "cmpxchg", "bts", "btr", "btc"):
        return "read/write" if (idx == 0 and mem) else "read"
    return "write" if (idx == 0 and mem) else "read"


def is_indirect_call_jump(mnem, ops):
    m = mnem.lower()
    direct_jcc = m.startswith("j") and m not in ("jecxz", "jcxz")
    if not (m.startswith("call") or m.startswith("jmp") or direct_jcc):
        return False
    o = ops.lower()
    if "[" in o:
        return True
    for r in REGS:
        if re.search(r"\b" + r + r"\b", o):
            return True
    if any(t in o for t in ("ptr", "far", "near", "qword", "dword", "word", "byte")):
        return True
    return False


pe_data = open(PEF, "rb").read()
pe_hash = hashlib.sha256(pe_data).hexdigest()
pe_match = pe_hash == EXP_PE

import pefile
pe = pefile.PE(data=pe_data, fast_load=True)
sections = []
for s in pe.sections:
    sections.append({
        "name": s.Name.rstrip(b"\x00").decode("latin1"),
        "rva": int(s.VirtualAddress),
        "va": BASE + int(s.VirtualAddress),
        "vsize": int(s.Misc_VirtualSize),
        "raw": int(s.PointerToRawData),
        "rsize": int(s.SizeOfRawData),
    })
size_headers = int(pe.OPTIONAL_HEADER.SizeOfHeaders)


def rva_to_off(rva):
    if rva < size_headers:
        return rva, "HEADER"
    for s in sections:
        span = max(s["vsize"], s["rsize"])
        if s["rva"] <= rva < s["rva"] + span:
            off = s["raw"] + (rva - s["rva"])
            if 0 <= off < len(pe_data):
                return off, s["name"]
    return None, "UNMAPPED"


def anchor(va):
    rva = va - BASE
    off, sec = rva_to_off(rva)
    win = pe_data[off:off + 16].hex() if off is not None else ""
    return rva, off, sec, win


def dword_occurrences(value):
    needle = struct.pack("<I", value)
    res = []
    pos = 0
    while True:
        i = pe_data.find(needle, pos)
        if i < 0:
            break
        rva = None
        sec = "UNMAPPED"
        if i < size_headers:
            rva = i
            sec = "HEADER"
        else:
            for s in sections:
                if s["raw"] <= i < s["raw"] + s["rsize"]:
                    rva = s["rva"] + (i - s["raw"])
                    sec = s["name"]
                    break
        va = BASE + rva if rva is not None else None
        res.append((i, va, sec))
        pos = i + 1
    return res


target_occ = dword_occurrences(TARGET)
fake_occ = {f: dword_occurrences(f) for f in FAKES}
a1 = anchor(TARGET)
a2 = anchor(ANCHOR2)

line_count = 0
parse_fail = 0
cr_seen = 0
tsv_hasher = hashlib.sha256()
global_hits = {g: [] for g in GLOBAL_ADDRS}
operand_target_rows = []
e8e9_hits = []
lea_hits = []
ret_addrs = []
crt_addrs = []
write90 = []
fake_exact_rows = {f: 0 for f in FAKES}
fake_operand_rows = {f: 0 for f in FAKES}
window_rows = {}
row_at = {}
buffer = []
last_ret = None
target_seen = False
body = None
body_prev = None
body_next = None

with open(TSV, "rb") as fh:
    for raw in fh:
        tsv_hasher.update(raw)
        line_count += 1
        if b"\r" in raw:
            cr_seen += 1
        text = raw.rstrip(b"\n").decode("utf-8", "replace")
        parts = text.split("\t")
        if len(parts) != 4:
            parse_fail += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        rb, mnem, ops = parts[1], parts[2], parts[3]
        m = mnem.lower()
        vals = [int(h, 16) for h in HEX_RE.findall(ops)]
        for g in GLOBAL_ADDRS:
            if g in vals:
                cls = classify(m, ops, g)
                global_hits[g].append((addr, rb, mnem, ops, cls))
                if g == 0xb78b90 and cls in ("write", "read/write"):
                    write90.append((addr, rb, mnem, ops, cls))
        if TARGET in vals:
            operand_target_rows.append((addr, rb, mnem, ops))
        for f in FAKES:
            if f in vals:
                fake_operand_rows[f] += 1
        if addr in FAKES:
            fake_exact_rows[addr] += 1
        if rb[:2] in ("e8", "e9") and len(rb) >= 10:
            try:
                rel = int.from_bytes(bytes.fromhex(rb[2:10]), "little", signed=True)
                tgt = addr + 5 + rel
                if tgt == TARGET:
                    e8e9_hits.append((addr, rb, mnem, ops, tgt))
            except ValueError:
                pass
        if LEA_DIR_RE.match(rb) or LEA_SIB_RE.match(rb):
            lea_hits.append((addr, rb, mnem, ops))
        is_ret = m.startswith("ret") or m in ("iret", "iretd", "iretw", "iretq")
        if any(n in ops.lower() for n in CRT_NAMES):
            crt_addrs.append(addr)
        if addr in (TARGET, ANCHOR2) or addr in FAKES:
            row_at[addr] = (rb, mnem, ops)
        if (TARGET <= addr < TARGET + 40) or (ANCHOR2 <= addr < ANCHOR2 + 40):
            window_rows[addr] = rb
        buffer.append((addr, rb, mnem, ops))
        if addr == TARGET:
            target_seen = True
        if is_ret:
            ret_addrs.append(addr)
            if target_seen and body is None:
                body = buffer[:]
                body_prev = last_ret
                body_next = addr
            last_ret = addr
            buffer = []

tsv_hash = tsv_hasher.hexdigest()
tsv_match = tsv_hash == EXP_TSV
rows_match = line_count == EXP_ROWS
ret_addrs.sort()
crt_addrs.sort()


def tsv_bytes_from(va, n=16):
    s = ""
    a = va
    while len(s) < n * 2:
        b = window_rows.get(a)
        if b:
            s += b.lower()
            a += len(b) // 2
        else:
            s += "??"
            a += 1
    return s[:n * 2]


out("SECTION 1: CONTROLS AND INPUT INTEGRITY")
out("tsv_path " + TSV)
out("pe_path " + PEF)
out("tsv_sha256 " + tsv_hash)
out("tsv_expected_sha256 " + EXP_TSV)
out("tsv_hash_match " + str(tsv_match))
out("pe_sha256 " + pe_hash)
out("pe_expected_sha256 " + EXP_PE)
out("pe_hash_match " + str(pe_match))
out("physical_line_count " + str(line_count))
out("expected_line_count " + str(EXP_ROWS))
out("row_count_match " + str(rows_match))
out("parse_failures " + str(parse_fail))
out("lines_containing_CR " + str(cr_seen))
out("POSITIVE_CONTROL hashes_and_rowcount_all_match " + str(tsv_match and pe_match and rows_match))
out("PE_SECTION_TABLE count " + str(len(sections)))
out("section name va rva virtual_size raw_offset raw_size")
for s in sections:
    out("section " + s["name"] + " " + hx(s["va"]) + " " + hx(s["rva"]) + " " +
        hx(s["vsize"]) + " " + hx(s["raw"]) + " " + hx(s["rsize"]))
out("image_base " + hx(BASE))

out("SECTION 2: GLOBAL OPERAND REFERENCES WITH READ/WRITE CLASSIFICATION")
for g in GLOBAL_ADDRS:
    out("GLOBAL " + hx(g) + " count " + str(len(global_hits[g])))
    for (addr, rb, mnem, ops, cls) in global_hits[g]:
        out("GREF " + hx(g) + " " + hx(addr) + " " + rb + " " + mnem + " " + ops + " CLASS " + cls)
    nonempty = all(h[4] for h in global_hits[g])
    out("GLOBAL " + hx(g) + " all_classifications_nonempty " + str(nonempty))
allcls = all(h[4] for g in GLOBAL_ADDRS for h in global_hits[g])
out("POSITIVE_CONTROL every_referenced_global_has_nonempty_classification " + str(allcls))

out("SECTION 3: OPERAND REFERENCES AND DIRECT BRANCHES TO TARGET")
out("target " + hx(TARGET))
out("operand_reference_rows_count " + str(len(operand_target_rows)))
for (addr, rb, mnem, ops) in operand_target_rows:
    out("TREF " + hx(addr) + " " + rb + " " + mnem + " " + ops)
if not operand_target_rows:
    out("ZERO_EXPLICIT operand_reference_rows_to_0x7d02be = 0")
out("e8_e9_computed_target_hits_count " + str(len(e8e9_hits)))
for (addr, rb, mnem, ops, tgt) in e8e9_hits:
    out("DIRECT " + hx(addr) + " " + rb + " " + mnem + " " + ops + " target " + hx(tgt))
if not e8e9_hits:
    out("ZERO_EXPLICIT e8_e9_rows_computing_target_0x7d02be = 0")

out("SECTION 4: RAW PE DWORD POINTERS AND TSV LEA ENCODINGS")
out("raw_le_dword_0x7d02be_count " + str(len(target_occ)))
for (off, va, sec) in target_occ:
    out("PDWORD file_offset " + hx(off) + " va " + (hx(va) if va is not None else "NONE") + " section " + sec)
if not target_occ:
    out("ZERO_EXPLICIT raw_le_dword_0x7d02be = 0")
out("tsv_lea_r32_disp32_0x7d02be_count " + str(len(lea_hits)))
for (addr, rb, mnem, ops) in lea_hits:
    out("LEA " + hx(addr) + " " + rb + " " + mnem + " " + ops)
if not lea_hits:
    out("ZERO_EXPLICIT tsv_lea_r32_disp32_0x7d02be = 0")
static_ptr = len(target_occ) > 0 or len(lea_hits) > 0
out("STATIC_POINTER_EXISTS " + str(static_ptr))

out("SECTION 5: RET-BOUNDED BODY CONTAINING TARGET")
out("target_seen_in_stream " + str(target_seen))
out("body_present " + str(body is not None))
out("body_preceding_ret " + (hx(body_prev) if body_prev is not None else "START_OF_STREAM"))
out("body_following_ret " + (hx(body_next) if body_next is not None else "END_OF_STREAM"))
if body is not None:
    out("body_instruction_count " + str(len(body)))
    out("body_start " + hx(body[0][0]) + " body_end " + hx(body[-1][0]))
    for (addr, rb, mnem, ops) in body:
        out("BODY " + hx(addr) + " " + rb + " " + mnem + " " + ops)
    indirect = [(addr, rb, mnem, ops) for (addr, rb, mnem, ops) in body
                if is_indirect_call_jump(mnem, ops)]
    out("body_indirect_call_jump_count " + str(len(indirect)))
    for (addr, rb, mnem, ops) in indirect:
        out("BODY_INDIRECT " + hx(addr) + " " + rb + " " + mnem + " " + ops)
else:
    out("body_instruction_count 0")
    out("body_indirect_call_jump_count 0")
    out("ZERO_EXPLICIT ret_bounded_body_for_0x7d02be = 0")

out("SECTION 6: WRITES TO 0xb78b90 AND CONTAINING BODIES")
out("write_rows_count " + str(len(write90)))
crt_write_count = 0
for (addr, rb, mnem, ops, cls) in write90:
    i = bisect.bisect_left(ret_addrs, addr)
    prev = ret_addrs[i - 1] if i > 0 else None
    nxt = ret_addrs[i] if i < len(ret_addrs) else None
    lo = prev if prev is not None else -1
    hi = nxt if nxt is not None else (1 << 64)
    crts = [c for c in crt_addrs if lo < c <= hi]
    if crts:
        crt_write_count += 1
    out("WRITE90 " + hx(addr) + " " + rb + " " + mnem + " " + ops + " CLASS " + cls)
    out("WRITE90_CONTEXT prev_ret " + (hx(prev) if prev is not None else "START_OF_STREAM") +
        " next_ret " + (hx(nxt) if nxt is not None else "END_OF_STREAM") +
        " body " + (hx(prev + 1) if prev is not None else "START") + ".." +
        (hx(nxt) if nxt is not None else "END") +
        " crt_call_count " + str(len(crts)) +
        " crt_calls " + ",".join(hx(c) for c in crts))
out("writes_in_crt_body_count " + str(crt_write_count))
if write90:
    guard_kind = "CRT_INITIALIZATION" if crt_write_count else "GAME_STATE"
else:
    guard_kind = "UNRESOLVED"
out("GUARD_CLASSIFICATION " + guard_kind)

out("SECTION 7: PE BYTE ANCHORS AND TSV VERIFICATION")
for label, va, an in (("A1", TARGET, a1), ("A2", ANCHOR2, a2)):
    rva, off, sec, win = an
    tsvwin = tsv_bytes_from(va)
    row = row_at.get(va)
    out("ANCHOR " + label + " va " + hx(va) + " rva " + hx(rva) +
        " file_offset " + (hx(off) if off is not None else "NONE") + " section " + sec)
    out("ANCHOR " + label + " pe_16bytes " + win)
    out("ANCHOR " + label + " tsv_16bytes " + tsvwin)
    out("ANCHOR " + label + " tsv_row " + (row[0] + " " + row[1] + " " + row[2] if row else "NONE"))
    ok = bool(row) and win.lower().startswith(row[0].lower()) and tsvwin == win.lower()
    out("ANCHOR " + label + " pe_matches_tsv " + str(ok))

out("SECTION 8: NEGATIVE CONTROLS AND VERDICT INPUTS")
for f in FAKES:
    out("FAKE " + hx(f) + " exact_tsv_rows " + str(fake_exact_rows[f]) +
        " operand_rows " + str(fake_operand_rows[f]) +
        " raw_le_dword_pointers " + str(len(fake_occ[f])))
fake_zero = all(fake_exact_rows[f] == 0 and fake_operand_rows[f] == 0 and len(fake_occ[f]) == 0 for f in FAKES)
out("NEGATIVE_CONTROL fake_addresses_all_zero " + str(fake_zero))
anchors_ok = all(row_at.get(v) is not None for v in (TARGET, ANCHOR2))
out("POSITIVE_CONTROL anchors_have_tsv_rows " + str(anchors_ok))
if static_ptr:
    verdict = "H1"
elif body is not None and any(is_indirect_call_jump(mm, oo) for (_, _, mm, oo) in body):
    verdict = "H2"
else:
    verdict = "H3"
out("VERDICT_INPUT static_pointer_exists " + str(static_ptr))
out("VERDICT_INPUT indirect_branches_in_body " +
    str(sum(1 for (_, _, mm, oo) in body if is_indirect_call_jump(mm, oo)) if body is not None else 0))
out("VERDICT_INPUT writes_in_crt_body " + str(crt_write_count > 0))
out("VERDICT " + verdict)
out("ALL_CONTROLS_PASS " + str(tsv_match and pe_match and rows_match and parse_fail == 0 and
                               allcls and fake_zero and anchors_ok))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(L) + "\n")
print("wrote", OUT, "lines", len(L), "verdict", verdict)
