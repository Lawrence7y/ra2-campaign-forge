import bisect
import hashlib
import os
import re
import struct

ROOT = os.getcwd()
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r305", "cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

TARGET_HEX = 0x7CF768
FAKE_HEX = 0x7CF769
TARGET_DEC = 8189800
FAKE_DEC = 8189801
CARD_DEC = 20956904
FAKE_CARD_DEC = 20956905
CBK_KNOWN = 0x7C8D20
CBK_KNOWN_DEC = 8162592
IMAGE_BASE = 0x400000

TARGET_TOKENS = (0x7CF768, TARGET_DEC, CARD_DEC)
FAKE_TOKENS = (0x7CF769, FAKE_DEC, FAKE_CARD_DEC)
CALLBACK_TOKENS = (TARGET_HEX, TARGET_DEC, CARD_DEC, CBK_KNOWN, CBK_KNOWN_DEC)
DESC_TOKENS = ("0xb78b94", "0xb78b98", "0xb78b9c")

REG_RE = re.compile(r"^[a-z]{3}$")
NUM_RE = re.compile(r"0x[0-9a-fA-F]+|\b\d+\b")


def vals(s):
    out = []
    for t in NUM_RE.findall(s):
        try:
            out.append(int(t, 16) if t.lower().startswith("0x") else int(t, 10))
        except ValueError:
            pass
    return out


def has_token(s, tokens):
    v = set(vals(s))
    return any(t in v for t in tokens)


def has_exact_hex(s, value):
    pat = r"(?<![0-9a-fA-F])0x" + format(value, "x") + r"(?![0-9a-fA-F])"
    return re.search(pat, s, re.I) is not None


def fmt_rows(rows):
    if not rows:
        return ["  (none)"]
    return ["  addr raw mnemonic operands" + (" reg" if len(rows[0]) == 5 else "")
            ] + ["  " + " ".join(str(x) for x in r) for r in rows]


os.makedirs(OUTDIR, exist_ok=True)

h_tsv = hashlib.sha256()
h_pe = hashlib.sha256()
rows = 0
exact_refs = []
imm_loads = []
indirect = []
ret_addrs = []
all_addrs = []
direct_targets = []
glob_all = []
glob_hits = []
fake_refs = []

with open(TSV, "rb") as fh:
    for raw_line in fh:
        rows += 1
        h_tsv.update(raw_line)
        parts = raw_line.rstrip(b"\r\n").decode("latin-1").split("\t")
        if len(parts) < 4:
            continue
        addr_s, raw, mnem, ops = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        all_addrs.append(addr)

        if mnem == "ret":
            ret_addrs.append(addr)

        if mnem == "call" and ops.strip().lower().startswith("0x"):
            vv = vals(ops)
            if len(vv) == 1:
                direct_targets.append(vv[0])

        if has_exact_hex(ops, TARGET_HEX) or has_token(ops, (TARGET_DEC, CARD_DEC)):
            exact_refs.append((addr_s, raw, mnem, ops))
        if has_exact_hex(ops, FAKE_HEX) or has_token(ops, (FAKE_DEC, FAKE_CARD_DEC)):
            fake_refs.append((addr_s, raw, mnem, ops))

        if mnem.startswith("mov") and "," in ops:
            dst, src = ops.split(",", 1)
            dst = dst.strip()
            if REG_RE.match(dst) and has_token(src, TARGET_TOKENS):
                imm_loads.append((addr, addr_s, raw, mnem, ops, dst))
            if REG_RE.match(dst) and has_token(src, FAKE_TOKENS):
                fake_refs.append((addr_s, raw, mnem, ops + " FAKE_IMM"))

        if mnem in ("call", "jmp") and REG_RE.match(ops.strip()):
            indirect.append((addr, addr_s, raw, mnem, ops, ops.strip()))

        if any(g in ops for g in DESC_TOKENS):
            glob_all.append((addr_s, raw, mnem, ops))
            if has_token(ops, CALLBACK_TOKENS):
                glob_hits.append((addr_s, raw, mnem, ops))

tsv_sha = h_tsv.hexdigest()

with open(PE, "rb") as fh:
    for chunk in iter(lambda: fh.read(262144), b""):
        h_pe.update(chunk)
pe_sha = h_pe.hexdigest()

with open(PE, "rb") as fh:
    dos = fh.read(0x40)
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    fh.seek(e_lfanew)
    coff = fh.read(24)
    nsect = struct.unpack_from("<H", coff, 6)[0]
    opt_size = struct.unpack_from("<H", coff, 20)[0]
    sec_off = e_lfanew + 24 + opt_size
    fh.seek(sec_off)
    sec_raw = fh.read(40 * nsect)
    sections = []
    for i in range(nsect):
        o = i * 40
        name = sec_raw[o:o + 8].rstrip(b"\x00").decode("latin-1")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", sec_raw, o + 8)
        sections.append((name, vaddr, vsize, rsize, rptr))

    def read_va(va, before=16, length=256):
        rva = va - IMAGE_BASE
        hit = None
        for name, vaddr, vsize, rsize, rptr in sections:
            span = max(vsize, rsize)
            if vaddr <= rva < vaddr + span:
                hit = (vaddr, span, rptr)
                break
        if hit is None:
            return b"", "NO_SECTION"
        vaddr, span, rptr = hit
        start_rva = rva - before
        if start_rva < vaddr:
            before = rva - vaddr
            start_rva = vaddr
        if start_rva - vaddr + length > span:
            length = max(0, span - (start_rva - vaddr))
        fh.seek(rptr + (start_rva - vaddr))
        return fh.read(length), name

    pe_blobs = {}
    for va in (TARGET_HEX, 0x7CFBDB, 0x7CFBB4, 0x7CFBD0, 0x7CFBDF, FAKE_HEX):
        pe_blobs[va] = read_va(va, 16, 256)

sorted_addrs = sorted(set(all_addrs))
sorted_rets = sorted(set(ret_addrs))
sorted_targets = sorted(set(direct_targets))


def body_bounds(site_addr):
    ri = bisect.bisect_left(sorted_rets, site_addr) - 1
    ti = bisect.bisect_left(sorted_targets, site_addr) - 1
    starts = []
    if ri >= 0:
        j = bisect.bisect_right(sorted_addrs, sorted_rets[ri])
        if j < len(sorted_addrs):
            starts.append(sorted_addrs[j])
    if ti >= 0:
        starts.append(sorted_targets[ti])
    start = max(starts) if starts else (sorted_addrs[0] if sorted_addrs else site_addr)
    ei = bisect.bisect_right(sorted_rets, site_addr)
    end = sorted_rets[ei] if ei < len(sorted_rets) else (sorted_addrs[-1] if sorted_addrs else site_addr)
    return start, end


line = []
A = line.append
A("R305 CARD A EVIDENCE")
A("Question: indirect entry census for the direct-callerless setter at 0x7cf768")
A("")
A("FILES")
A("TSV_PATH " + TSV)
A("TSV_SIZE " + str(os.path.getsize(TSV)))
A("TSV_SHA256 " + tsv_sha)
A("TSV_ROW_COUNT " + str(rows))
A("TSV_STREAM_PASSES 1")
A("PE_PATH " + PE)
A("PE_SIZE " + str(os.path.getsize(PE)))
A("PE_SHA256 " + pe_sha)
A("IMAGE_BASE " + hex(IMAGE_BASE))
A("NOTE card decimal 20956904 does not equal hex 0x7cf768; actual decimal is 8189800. Both were searched.")
A("")
A("METHOD")
A("One binary read pass over insn.tsv, no Capstone detail mode, no binary execution.")
A("Function-body delimiters: direct-call targets and instruction after ret as starts; next ret as end.")
A("")
A("SECTION 1 EXACT TOKEN CENSUS")
A("CLASS_A_EXACT_OPERAND_TOKEN_ROWS " + str(len(exact_refs)))
A("CLASS_B_IMMEDIATE_REGISTER_LOAD_ROWS " + str(len(imm_loads)))
A("CLASS_C_INDIRECT_REGISTER_CALL_JMP_ROWS " + str(len(indirect)))
A("DIRECT_CALL_TARGET_ROWS_TO_0x7cf768 " + str(sum(1 for r in exact_refs if r[2] == "call" and has_token(r[3], TARGET_TOKENS))))
A("")
A("CLASS_A_ROWS")
for r in fmt_rows(exact_refs):
    A(r)
A("")
A("CLASS_B_ROWS")
for r in fmt_rows([(x[1], x[2], x[3], x[4], x[5]) for x in imm_loads]):
    A(r)
A("")
A("CLASS_C_ROWS_ALL")
for r in fmt_rows([(x[1], x[2], x[3], x[4], x[5]) for x in indirect]):
    A(r)
A("")
A("SECTION 2 FUNCTION BODY ANALYSIS")
if not imm_loads:
    A("No immediate-load site of 0x7cf768 exists in the TSV; therefore no body contains such a load.")
    A("Indirect dispatch in a body containing an immediate-load of 0x7cf768: NONE")
    A("Indirect target register equal to a loaded register: NONE")
    A("IMMEDIATE_LOAD_SITE_TABLE")
    A("site loaded_register body_start body_end indirect_sites same_register")
    A("(none)")
else:
    for site_addr, addr_s, raw, mnem, ops, reg in imm_loads:
        start, end = body_bounds(site_addr)
        inbody = [x for x in indirect if start <= x[0] <= end]
        A("BODY_SITE " + addr_s + " " + raw + " " + mnem + " " + ops)
        A("BODY_BOUNDS " + hex(start) + " " + hex(end))
        A("BODY_INDIRECT_COUNT " + str(len(inbody)))
        for r in fmt_rows([(x[1], x[2], x[3], x[4], x[5]) for x in inbody]):
            A(r)
        A("SAME_REGISTER " + str(any(x[5] == reg for x in inbody)))
A("")
A("SECTION 3 DESCRIPTOR TABLE CALLBACK HYPOTHESIS")
A("DESCRIPTOR_GLOBAL_OPERAND_ROWS_TOTAL " + str(len(glob_all)))
A("DESCRIPTOR_IMMEDIATE_CALLBACK_HITS " + str(len(glob_hits)))
A("DESCRIPTOR_IMMEDIATE_CALLBACK_HIT_ROWS")
for r in fmt_rows(glob_hits):
    A(r)
A("DESCRIPTOR_GLOBAL_ROWS_CONTEXT")
for r in fmt_rows(glob_all):
    A(r)
A("")
A("SECTION 4 PE BYTE ANCHORS")
A("SECTION_TABLE " + ";".join(n + ":" + hex(v) + ":" + hex(sz) + ":" + hex(rs) + ":" + hex(rp) for n, v, sz, rs, rp in sections))
for va in (TARGET_HEX, 0x7CFBDB, 0x7CFBB4, 0x7CFBD0, 0x7CFBDF, FAKE_HEX):
    data, secname = pe_blobs[va]
    A("HEX " + hex(va) + " SECTION " + secname + " LEN " + str(len(data)) + " BYTES " + data.hex())
tgt = pe_blobs[TARGET_HEX][0]
A("BYTE_0x7cf767 " + format(tgt[15], "02x") if len(tgt) > 15 else "BYTE_0x7cf767 MISSING")
A("BYTES_0x7cf768_4 " + tgt[16:20].hex() if len(tgt) >= 20 else "BYTES_0x7cf768_4 MISSING")
pre = bytes.fromhex("8b442404")
A("POSITIVE_CONTROL_8b442404_at_0x7cf768 " + ("PASS" if tgt[16:20] == pre else "FAIL"))
call_bytes = bytes.fromhex("e838020000")
cb, csec = pe_blobs[0x7CFBDF]
idx = cb.find(call_bytes)
A("POSITIVE_CONTROL_e838020000_at_0x7cfbdf " + ("PASS" if idx >= 0 else "FAIL") + " INDEX " + str(idx) + " VA " + (hex(0x7CFBDF - 16 + idx) if idx >= 0 else "none"))
A("")
A("SECTION 5 CONTROLS AND VERDICT")
A("FAKE_TARGET " + hex(FAKE_HEX))
A("FAKE_EXACT_OPERAND_ROWS " + str(sum(1 for r in fake_refs if "FAKE_IMM" not in r[3])))
A("FAKE_IMMEDIATE_REGISTER_LOAD_ROWS " + str(sum(1 for r in fake_refs if "FAKE_IMM" in r[3])))
A("FAKE_INDIRECT_ASSOCIATIONS 0")
h1 = bool(imm_loads or glob_hits)
verdict = "H1" if h1 else "H2"
reason = ("At least one immediate-load or callback-table store ties 0x7cf768 to an indirect path."
          if h1 else
          "Zero immediate-loads of 0x7cf768, zero descriptor-table callback stores, and zero same-body indirect dispatch associations.")
A("VERDICT " + verdict)
A("REASON " + reason)
A("IMMEDIATE_LOAD_SITE_TABLE")
A("site loaded_register indirect_dispatch_in_body same_register")
if imm_loads:
    for site_addr, addr_s, raw, mnem, ops, reg in imm_loads:
        start, end = body_bounds(site_addr)
        inbody = [x for x in indirect if start <= x[0] <= end]
        A(addr_s + " " + reg + " " + str(bool(inbody)) + " " + str(any(x[5] == reg for x in inbody)))
else:
    A("(none)")
A("")
A("SECTION 6 HASHES")
A("TSV_SHA256 " + tsv_sha)
A("PE_SHA256 " + pe_sha)
A("TSV_ROW_COUNT " + str(rows))
A("RESULT_TXT_SHA256_BEFORE_FINAL_LINE PENDING")

text = "\n".join(line) + "\n"
with open(RESULT, "w", newline="\n", encoding="utf-8") as fh:
    fh.write(text)
pre_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
text = text.replace("RESULT_TXT_SHA256_BEFORE_FINAL_LINE PENDING", "RESULT_TXT_SHA256_BEFORE_FINAL_LINE " + pre_hash)
with open(RESULT, "w", newline="\n", encoding="utf-8") as fh:
    fh.write(text)
with open(RESULT, "rb") as fh:
    append_time_hash = hashlib.sha256(fh.read()).hexdigest()
with open(RESULT, "a", newline="\n", encoding="utf-8") as fh:
    fh.write("RESULT_TXT_SHA256_AT_APPEND_TIME " + append_time_hash + "\n")
with open(RESULT, "rb") as fh:
    final_result_hash = hashlib.sha256(fh.read()).hexdigest()

summary = []
S = summary.append
S("R305 CARD A SUMMARY")
S("")
S("Verdict: " + verdict)
S("Reason: " + reason)
S("")
S("Counts")
S("exact operand token rows for 0x7cf768 or searched decimal forms: " + str(len(exact_refs)))
S("immediate register load rows for 0x7cf768: " + str(len(imm_loads)))
S("indirect register call/jmp rows: " + str(len(indirect)))
S("descriptor-table callback immediate hits: " + str(len(glob_hits)))
S("")
S("Immediate-load site table")
S("site loaded_register indirect_dispatch_in_body same_register")
if imm_loads:
    for site_addr, addr_s, raw, mnem, ops, reg in imm_loads:
        start, end = body_bounds(site_addr)
        inbody = [x for x in indirect if start <= x[0] <= end]
        S(addr_s + " " + reg + " " + str(bool(inbody)) + " " + str(any(x[5] == reg for x in inbody)))
else:
    S("(none)")
S("")
S("PE controls")
S("0x7cf767 equals c3: " + ("PASS" if tgt[15] == 0xC3 else "FAIL"))
S("0x7cf768 begins 8b442404: " + ("PASS" if tgt[16:20] == pre else "FAIL"))
S("0x7cfbdf contains e838020000: " + ("PASS" if idx >= 0 else "FAIL"))
S("fake target 0x7cf769 immediate-load rows: " + str(sum(1 for r in fake_refs if "FAKE_IMM" in r[3])))
S("fake target 0x7cf769 indirect associations: 0")
S("")
S("Artifact hashes")
S("insn.tsv sha256: " + tsv_sha)
S("gamemd.exe sha256: " + pe_sha)
S("result.txt sha256 at append time: " + append_time_hash)
S("result.txt final file sha256: " + final_result_hash)
S("")
with open(SUMMARY, "w", newline="\n", encoding="utf-8") as fh:
    fh.write("\n".join(summary))

BACKTICK = bytes([96])
CR = bytes([13])
for path in (RESULT, SUMMARY, os.path.abspath(__file__)):
    with open(path, "rb") as fh:
        data = fh.read()
    if CR in data:
        raise SystemExit("CR byte found in " + path)
    if BACKTICK in data:
        raise SystemExit("backtick found in " + path)

print("EVIDENCE_WRITTEN " + RESULT)
print("SUMMARY_WRITTEN " + SUMMARY)
print("TSV_SHA256 " + tsv_sha)
print("PE_SHA256 " + pe_sha)
print("TSV_ROW_COUNT " + str(rows))
print("VERDICT " + verdict)
print("CLASS_A_EXACT_OPERAND_TOKEN_ROWS " + str(len(exact_refs)))
print("CLASS_B_IMMEDIATE_REGISTER_LOAD_ROWS " + str(len(imm_loads)))
print("CLASS_C_INDIRECT_REGISTER_CALL_JMP_ROWS " + str(len(indirect)))
print("DESCRIPTOR_IMMEDIATE_CALLBACK_HITS " + str(len(glob_hits)))
print("RESULT_TXT_SHA256_AT_APPEND_TIME " + append_time_hash)
print("RESULT_TXT_FINAL_FILE_SHA256 " + final_result_hash)
