import hashlib
import os
import re
import sys
from collections import deque

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
CARD = BASE + "/lead/next_re_20261117_r14/_cards/_cards/R297AL-A.md"
OUTDIR = BASE + "/_r297al/cardA"
RESULT = OUTDIR + "/result.txt"
SUMMARY = OUTDIR + "/SUMMARY_A.md"
EVIDENCE = OUTDIR + "/evidence.py"

TARGET = 0x6d0081
GLOBAL = 0xb0cc1c
FAKE = 0xb0cc1d
IMAGE_BASE = 0x400000
TEXT_VA = 0x401000
TEXT_RAW = 0x1000
TEXT_SIZE = 0x3e0000
TEXT_END = TEXT_VA + TEXT_SIZE
POS_ANCHOR_VA = 0x6cfd20
POS_ANCHOR_EXPECTED = bytes([0x89, 0x14, 0x8d, 0x78, 0xcb, 0xb0, 0x00])
NEG_ANCHOR_VA = 0x6cfd28

TOKEN_GLOBAL = re.compile(r"(?<![0-9a-fA-F])0xb0cc1c(?![0-9a-fA-F])", re.I)
TOKEN_FAKE = re.compile(r"(?<![0-9a-fA-F])0xb0cc1d(?![0-9a-fA-F])", re.I)
TOKEN_ANY = re.compile(r"0x[0-9a-fA-F]+")
WRITE_SUFFIX = re.compile(r",\s*0xb0cc1c\s*$", re.I)
WRITE_PREFIX = re.compile(r"^dword ptr \[0xb0cc1c\]\s*,\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*$", re.I)
READ_TOKEN = "dword ptr [0xb0cc1c]"

lines = []
sanitized_cr = 0
sanitized_backtick = 0


def san(value):
    global sanitized_cr, sanitized_backtick
    s = str(value)
    c = s.count(chr(13))
    if c:
        sanitized_cr += c
        s = s.replace(chr(13), "")
    c = s.count(chr(96))
    if c:
        sanitized_backtick += c
        s = s.replace(chr(96), "'")
    return s


def emit(value):
    lines.append(san(value))


def hx(value):
    return "0x%x" % value


def fmt_bytes(data):
    return " ".join("%02x" % b for b in data)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def file_counts(path):
    with open(path, "rb") as f:
        data = f.read()
    return data.count(b"\r"), data.count(chr(96).encode("ascii"))


def is_direct_write(mnemonic, operands):
    ops = operands.strip()
    return mnemonic == "mov" and bool(TOKEN_GLOBAL.search(ops)) and bool(WRITE_SUFFIX.search(ops) or WRITE_PREFIX.match(ops))


def is_direct_read(operands):
    parts = operands.split(",", 1)
    return len(parts) == 2 and READ_TOKEN in parts[1].lower()


def is_ret(mnemonic, bytes_lower):
    return mnemonic == "ret" or bytes_lower.startswith("c3") or bytes_lower.startswith("c2") or bytes_lower.startswith("cb") or bytes_lower.startswith("ca")


os.makedirs(OUTDIR, exist_ok=True)

tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE)
card_sha = sha256_file(CARD)

emit("R297AL_CARD_A_EVIDENCE")
emit("TSV_PATH " + TSV)
emit("TSV_SHA256 " + tsv_sha)
emit("PE_PATH " + PE)
emit("PE_SHA256 " + pe_sha)
emit("CARD_SHA256 " + card_sha)
emit("IMAGE_BASE " + hx(IMAGE_BASE))
emit("TEXT_VA " + hx(TEXT_VA) + " TEXT_RAW " + hx(TEXT_RAW) + " TEXT_SIZE " + hx(TEXT_SIZE))
emit("TOKEN_RULE lowercase exact hex token with non-hex left and right boundaries")
emit("DIRECT_WRITE_RULE mnemonic mov and operands suffix comma 0xb0cc1c")
emit("DIRECT_READ_RULE second operand contains dword ptr [0xb0cc1c]")
emit("DIRECT_EDGE_RULE decoded byte prefix e8 or e9 length 5 and target equals site address plus 5 plus signed rel32")
emit("INDIRECT_EDGES_COUNTED_AS_DIRECT 0")

global_refs = []
fake_refs = []
e8e9_rows = []
token_hits = []
malformed = 0
e8e9_malformed = 0
rows_total = 0
addr_inversions = 0
last_addr = None

last_ret = None
pending_body_start = None
since_rows = 0
since_e8 = 0
since_e9 = 0
since_writes = []

target_seen = False
target_row = None
target_index = -1
prev_rows = []
next_rows = []
body_start = None
body_end = None
body_row_count = 0
body_e8_count = 0
body_e9_count = 0
body_other_writes = []
body_done = False
prev_deque = deque(maxlen=12)

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for raw in f:
        line = raw.rstrip("\r\n")
        parts = line.split("\t", 3)
        if len(parts) != 4:
            malformed += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            malformed += 1
            continue
        rows_total += 1
        if last_addr is not None and addr < last_addr:
            addr_inversions += 1
        last_addr = addr

        bytes_lower = parts[1].lower().strip()
        mnemonic = parts[2]
        operands = parts[3]
        cur_write = is_direct_write(mnemonic, operands)
        cur_e8 = bytes_lower.startswith("e8") and len(bytes_lower) == 10
        cur_e9 = bytes_lower.startswith("e9") and len(bytes_lower) == 10

        if TOKEN_GLOBAL.search(operands):
            cls = "write" if cur_write else ("read" if is_direct_read(operands) else "other")
            global_refs.append((addr, bytes_lower, mnemonic, operands, cls))
        if TOKEN_FAKE.search(operands):
            cls = "write" if mnemonic == "mov" and re.search(r",\s*0xb0cc1d\s*$", operands, re.I) else ("read" if "dword ptr [0xb0cc1d]" in operands.lower() else "other")
            fake_refs.append((addr, bytes_lower, mnemonic, operands, cls))

        if bytes_lower.startswith("e8") or bytes_lower.startswith("e9"):
            if len(bytes_lower) == 10:
                try:
                    disp = int.from_bytes(bytes.fromhex(bytes_lower[2:10]), "little", signed=True)
                    dst = addr + 5 + disp
                    e8e9_rows.append((dst, addr, bytes_lower, mnemonic, operands))
                except ValueError:
                    e8e9_malformed += 1
            else:
                e8e9_malformed += 1

        for m in TOKEN_ANY.finditer(operands):
            try:
                value = int(m.group(0), 16)
            except ValueError:
                continue
            if TEXT_VA <= value < TEXT_END:
                token_hits.append((value, addr, bytes_lower, mnemonic, operands))

        was_target_seen = target_seen
        if addr == TARGET and not target_seen:
            target_index = rows_total - 1
            target_row = (addr, bytes_lower, mnemonic, operands, line)
            prev_rows = list(prev_deque)
            if last_ret is not None and pending_body_start is not None:
                body_start = pending_body_start
                body_end = None
                body_row_count = since_rows + 1
                body_e8_count = since_e8
                body_e9_count = since_e9
                body_other_writes = list(since_writes)
            target_seen = True

        if not was_target_seen:
            prev_deque.append((addr, bytes_lower, mnemonic, operands))
        else:
            if len(next_rows) < 12:
                next_rows.append((addr, bytes_lower, mnemonic, operands))
            if body_start is not None and not body_done and addr > TARGET:
                if is_ret(mnemonic, bytes_lower):
                    if body_end is None:
                        body_end = addr
                    body_done = True
                else:
                    body_row_count += 1
                    if cur_e8:
                        body_e8_count += 1
                    if cur_e9:
                        body_e9_count += 1
                    if cur_write and addr != TARGET:
                        body_other_writes.append((addr, bytes_lower, mnemonic, operands))

        if is_ret(mnemonic, bytes_lower):
            last_ret = (addr, bytes_lower, mnemonic, operands)
            pending_body_start = None
            since_rows = 0
            since_e8 = 0
            since_e9 = 0
            since_writes = []
        else:
            if last_ret is not None and bytes_lower != "90" and pending_body_start is None:
                pending_body_start = addr
            since_rows += 1
            if cur_e8:
                since_e8 += 1
            if cur_e9:
                since_e9 += 1
            if cur_write:
                since_writes.append((addr, bytes_lower, mnemonic, operands))

pe_file = open(PE, "rb")


def pe_bytes(va, count):
    off = va - IMAGE_BASE
    if off < 0 or off + count > TEXT_RAW + TEXT_SIZE:
        return b""
    pe_file.seek(off)
    return pe_file.read(count)


write_count = sum(1 for r in global_refs if r[4] == "write")
read_count = sum(1 for r in global_refs if r[4] == "read")
other_count = sum(1 for r in global_refs if r[4] == "other")
target_present = target_row is not None
target_direct_write = bool(target_row and is_direct_write(target_row[2], target_row[3]))

emit("STREAM_ROWS_TOTAL " + str(rows_total))
emit("ADDR_ORDER_INVERSIONS " + str(addr_inversions))
emit("MALFORMED_ROWS " + str(malformed))
emit("E8E9_MALFORMED_ROWS " + str(e8e9_malformed))

emit("SECTION_1_GLOBAL_REFERENCES")
emit("GLOBAL_TOKEN " + hx(GLOBAL))
emit("GLOBAL_REF_TOTAL " + str(len(global_refs)))
emit("GLOBAL_WRITE_COUNT " + str(write_count))
emit("GLOBAL_READ_COUNT " + str(read_count))
emit("GLOBAL_OTHER_COUNT " + str(other_count))
for addr, bytes_lower, mnemonic, operands, cls in global_refs:
    anchor = fmt_bytes(pe_bytes(addr, 16))
    emit("GLOBAL_REF addr=%s bytes=%s mnemonic=%s operands=%s class=%s pe16=%s" % (hx(addr), bytes_lower, mnemonic, operands, cls, anchor))
emit("TARGET_ROW_PRESENT " + str(1 if target_present else 0))
if target_row:
    emit("TARGET_ROW_VERBATIM " + target_row[4])
    emit("TARGET_ROW addr=%s bytes=%s mnemonic=%s operands=%s" % (hx(target_row[0]), target_row[1], target_row[2], target_row[3]))
    emit("TARGET_ROW_INDEX_ZERO_BASED " + str(target_index))
    emit("TARGET_ROW_IS_DIRECT_WRITE " + str(1 if target_direct_write else 0))
else:
    emit("TARGET_ROW_VERBATIM MISSING")
    emit("TARGET_ROW_IS_DIRECT_WRITE 0")

emit("SECTION_2_RET_BOUNDED_BODY")
emit("BODY_START " + (hx(body_start) if body_start is not None else "UNRESOLVED"))
emit("BODY_END " + (hx(body_end) if body_end is not None else "UNRESOLVED"))
emit("BODY_ROW_COUNT " + str(body_row_count))
if body_start is not None and body_end is not None:
    emit("BODY_ADDRESS_SPAN " + str(body_end - body_start))
    emit("BODY_INCLUSIVE_BYTE_COUNT " + str(body_end - body_start))
else:
    emit("BODY_ADDRESS_SPAN UNRESOLVED")
    emit("BODY_INCLUSIVE_BYTE_COUNT UNRESOLVED")
emit("BODY_NEIGHBOR_ROWS_REQUESTED 12")
emit("BODY_NEIGHBOR_ROWS_EMITTED " + str(len(prev_rows) + 1 + len(next_rows)))
for i, row in enumerate(prev_rows):
    emit("BODY_ROW offset=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (i - len(prev_rows), hx(row[0]), row[1], row[2], row[3]))
if target_row:
    emit("BODY_ROW offset=0 addr=%s bytes=%s mnemonic=%s operands=%s" % (hx(target_row[0]), target_row[1], target_row[2], target_row[3]))
for i, row in enumerate(next_rows):
    emit("BODY_ROW offset=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (i + 1, hx(row[0]), row[1], row[2], row[3]))

target_pe = pe_bytes(TARGET, 16) if target_present else b""
emit("TARGET_PE_WINDOW16 " + fmt_bytes(target_pe))
if target_row:
    tb = target_row[1]
    tsv_opcode_ok = tb.startswith("a3")
    tsv_disp_ok = tb[2:10] == "1cccb000"
    pe_opcode_ok = len(target_pe) >= 1 and target_pe[0] == 0xa3
    pe_disp_ok = len(target_pe) >= 5 and target_pe[1:5] == bytes([0x1c, 0xcc, 0xb0, 0x00])
else:
    tsv_opcode_ok = False
    tsv_disp_ok = False
    pe_opcode_ok = False
    pe_disp_ok = False
emit("TARGET_TSV_BYTES " + (target_row[1] if target_row else "MISSING"))
emit("TARGET_TSV_OPCODE_A3_OK " + str(1 if tsv_opcode_ok else 0))
emit("TARGET_TSV_DISP_1CCCB000_OK " + str(1 if tsv_disp_ok else 0))
emit("TARGET_PE_OPCODE_A3_OK " + str(1 if pe_opcode_ok else 0))
emit("TARGET_PE_DISP_1CCCB000_OK " + str(1 if pe_disp_ok else 0))

edges_body = sorted([r for r in e8e9_rows if body_start is not None and r[0] == body_start], key=lambda r: r[1])
edges_writer = sorted([r for r in e8e9_rows if r[0] == TARGET], key=lambda r: r[1])
tokens_body = sorted([r for r in token_hits if body_start is not None and r[0] == body_start], key=lambda r: r[1])
tokens_writer = sorted([r for r in token_hits if r[0] == TARGET], key=lambda r: r[1])

emit("SECTION_3_DECODED_IN_EDGES")
emit("EDGE_TARGET_BODY_START " + (hx(body_start) if body_start is not None else "UNRESOLVED"))
emit("EDGE_BODY_START_E8_COUNT " + str(sum(1 for r in edges_body if r[2].startswith("e8"))))
emit("EDGE_BODY_START_E9_COUNT " + str(sum(1 for r in edges_body if r[2].startswith("e9"))))
emit("EDGE_BODY_START_TOTAL " + str(len(edges_body)))
for dst, addr, bytes_lower, mnemonic, operands in edges_body:
    emit("EDGE_BODY_START_ROW site=%s bytes=%s mnemonic=%s operands=%s decoded_target=%s pe16=%s" % (hx(addr), bytes_lower, mnemonic, operands, hx(dst), fmt_bytes(pe_bytes(addr, 16))))
emit("EDGE_TARGET_WRITER " + hx(TARGET))
emit("EDGE_WRITER_E8_COUNT " + str(sum(1 for r in edges_writer if r[2].startswith("e8"))))
emit("EDGE_WRITER_E9_COUNT " + str(sum(1 for r in edges_writer if r[2].startswith("e9"))))
emit("EDGE_WRITER_TOTAL " + str(len(edges_writer)))
for dst, addr, bytes_lower, mnemonic, operands in edges_writer:
    emit("EDGE_WRITER_ROW site=%s bytes=%s mnemonic=%s operands=%s decoded_target=%s pe16=%s" % (hx(addr), bytes_lower, mnemonic, operands, hx(dst), fmt_bytes(pe_bytes(addr, 16))))

emit("TOKEN_HITS_BODY_START_COUNT " + str(len(tokens_body)))
for token, addr, bytes_lower, mnemonic, operands in tokens_body:
    emit("TOKEN_HITS_BODY_START_ROW token=%s site=%s bytes=%s mnemonic=%s operands=%s" % (hx(token), hx(addr), bytes_lower, mnemonic, operands))
emit("TOKEN_HITS_WRITER_COUNT " + str(len(tokens_writer)))
for token, addr, bytes_lower, mnemonic, operands in tokens_writer:
    emit("TOKEN_HITS_WRITER_ROW token=%s site=%s bytes=%s mnemonic=%s operands=%s" % (hx(token), hx(addr), bytes_lower, mnemonic, operands))

edge_set_body = set((r[1], r[0]) for r in edges_body)
token_set_body = set((r[1], r[0]) for r in tokens_body)
edge_set_writer = set((r[1], r[0]) for r in edges_writer)
token_set_writer = set((r[1], r[0]) for r in tokens_writer)
emit("TOKEN_DIRECT_OVERLAP_BODY_START " + str(len(edge_set_body & token_set_body)))
emit("TOKEN_ONLY_BODY_START " + str(len(token_set_body - edge_set_body)))
emit("DECODED_ONLY_BODY_START " + str(len(edge_set_body - token_set_body)))
emit("TOKEN_DIRECT_OVERLAP_WRITER " + str(len(edge_set_writer & token_set_writer)))
emit("TOKEN_ONLY_WRITER " + str(len(token_set_writer - edge_set_writer)))
emit("DECODED_ONLY_WRITER " + str(len(edge_set_writer - token_set_writer)))
emit("DISCREPANCY_EXPLANATION token-only hits are literal address operands or non-E8/E9 encodings and are not counted as direct edges; decoded-only hits are decoded E8/E9 targets whose operand text lacks the exact 0x-prefixed token")
emit("INDIRECT_EDGES_PROMOTED_TO_DIRECT 0")

emit("SECTION_4_BODY_COMPOSITION")
emit("BODY_DIRECT_CALL_COUNT_E8 " + str(body_e8_count))
emit("BODY_DIRECT_JMP_COUNT_E9 " + str(body_e9_count))
emit("BODY_DIRECT_E8E9_TOTAL " + str(body_e8_count + body_e9_count))
emit("BODY_OTHER_DIRECT_WRITES_COUNT " + str(len(body_other_writes)))
for addr, bytes_lower, mnemonic, operands in body_other_writes:
    emit("BODY_OTHER_DIRECT_WRITE addr=%s bytes=%s mnemonic=%s operands=%s" % (hx(addr), bytes_lower, mnemonic, operands))
isolated = body_e8_count + body_e9_count == 0 and len(body_other_writes) == 0
body_role = "isolated_producer" if isolated else "larger_dispatcher"
emit("BODY_ROLE " + body_role)
emit("BODY_ROLE_BASIS e8e9_total=%d other_direct_writes=%d" % (body_e8_count + body_e9_count, len(body_other_writes)))

emit("SECTION_5_CONTROLS")
pos_actual = pe_bytes(POS_ANCHOR_VA, len(POS_ANCHOR_EXPECTED))
neg_actual = pe_bytes(NEG_ANCHOR_VA, 8)
emit("POS_ANCHOR_ADDR " + hx(POS_ANCHOR_VA))
emit("POS_ANCHOR_EXPECTED " + fmt_bytes(POS_ANCHOR_EXPECTED))
emit("POS_ANCHOR_ACTUAL " + fmt_bytes(pos_actual))
pos_ok = pos_actual == POS_ANCHOR_EXPECTED
emit("POS_ANCHOR_OK " + str(1 if pos_ok else 0))
emit("NEG_ANCHOR_ADDR " + hx(NEG_ANCHOR_VA))
emit("NEG_ANCHOR_ACTUAL " + fmt_bytes(neg_actual))
neg_ok = len(neg_actual) == 8 and all(b == 0x90 for b in neg_actual)
emit("NEG_NOP_CONTROL_OK " + str(1 if neg_ok else 0))
emit("FAKE_TOKEN " + hx(FAKE))
emit("FAKE_REF_TOTAL " + str(len(fake_refs)))
for addr, bytes_lower, mnemonic, operands, cls in fake_refs:
    emit("FAKE_REF addr=%s bytes=%s mnemonic=%s operands=%s class=%s" % (hx(addr), bytes_lower, mnemonic, operands, cls))
fake_differs = len(fake_refs) != len(global_refs)
emit("FAKE_DIFFERS_FROM_GLOBAL " + str(1 if fake_differs else 0))
emit("SOURCE_TSV_SHA256 " + tsv_sha)
emit("SOURCE_PE_SHA256 " + pe_sha)
emit("SANITIZED_CR_REPLACEMENTS " + str(sanitized_cr))
emit("SANITIZED_BACKTICK_REPLACEMENTS " + str(sanitized_backtick))

body_edge_sites = set(r[1] for r in edges_body)
writer_edge_sites = set(r[1] for r in edges_writer)
distinct_edges = len(edges_body) > 0 and body_edge_sites != writer_edge_sites
unique_writer = write_count == 1 and len(global_refs) > 0 and global_refs[[r[4] for r in global_refs].index("write")][0] == TARGET
anchor_ok = pos_ok and neg_ok and tsv_opcode_ok and tsv_disp_ok and pe_opcode_ok and pe_disp_ok
h1 = bool(target_present and target_direct_write and unique_writer and body_start is not None and body_end is not None and distinct_edges and anchor_ok and fake_differs and addr_inversions == 0)
verdict = "H1" if h1 else "H2"

emit("SECTION_6_VERDICT")
emit("VERDICT_INPUT_TARGET_PRESENT " + str(1 if target_present else 0))
emit("VERDICT_INPUT_TARGET_DIRECT_WRITE " + str(1 if target_direct_write else 0))
emit("VERDICT_INPUT_UNIQUE_DIRECT_WRITER " + str(1 if unique_writer else 0))
emit("VERDICT_INPUT_BODY_BOUNDED " + str(1 if body_start is not None and body_end is not None else 0))
emit("VERDICT_INPUT_DISTINCT_DECODED_IN_EDGES " + str(1 if distinct_edges else 0))
emit("VERDICT_INPUT_BYTE_ANCHORS_OK " + str(1 if anchor_ok else 0))
emit("VERDICT_INPUT_FAKE_DIFFERS " + str(1 if fake_differs else 0))
emit("VERDICT_INPUT_ADDR_ORDER_OK " + str(1 if addr_inversions == 0 else 0))
emit("VERDICT " + verdict)

result_row_count = len(lines) + 3
lines.append("RESULT_ROW_COUNT " + str(result_row_count))
lines.append("RESULT_CR_COUNT 0")
lines.append("RESULT_BACKTICK_COUNT 0")
result_text = "\n".join(lines) + "\n"
assert result_text.count(chr(13)) == 0
assert result_text.count(chr(96)) == 0
with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write(result_text)

result_sha = hashlib.sha256(result_text.encode("utf-8")).hexdigest()
evidence_cr, evidence_bt = file_counts(EVIDENCE)
result_cr, result_bt = file_counts(RESULT)

turns = os.environ.get("ACTUAL_EXECUTOR_TURNS", "not available")
summary = []
summary.append("R297AL_CARD_A_SUMMARY")
summary.append("VERDICT " + verdict)
summary.append("REQUESTED_TURNS 80")
summary.append("ACTUAL_EXECUTOR_TURNS " + turns)
summary.append("TSV_SHA256 " + tsv_sha)
summary.append("PE_SHA256 " + pe_sha)
summary.append("CARD_SHA256 " + card_sha)
summary.append("RESULT_SHA256 " + result_sha)
summary.append("TSV_ROWS " + str(rows_total))
summary.append("RESULT_ROWS " + str(result_row_count))
summary.append("GLOBAL_REF_TOTAL " + str(len(global_refs)))
summary.append("GLOBAL_WRITE_COUNT " + str(write_count))
summary.append("GLOBAL_READ_COUNT " + str(read_count))
summary.append("GLOBAL_OTHER_COUNT " + str(other_count))
summary.append("TARGET " + hx(TARGET) + " PRESENT " + str(1 if target_present else 0) + " DIRECT_WRITE " + str(1 if target_direct_write else 0))
summary.append("TARGET_BYTES " + (target_row[1] if target_row else "MISSING") + " OPCODE_A3_OK " + str(1 if tsv_opcode_ok else 0) + " DISP_1CCCB000_OK " + str(1 if tsv_disp_ok else 0))
summary.append("TARGET_PE_WINDOW16 " + fmt_bytes(target_pe))
summary.append("BODY_START " + (hx(body_start) if body_start is not None else "UNRESOLVED"))
summary.append("BODY_END " + (hx(body_end) if body_end is not None else "UNRESOLVED"))
summary.append("BODY_ROW_COUNT " + str(body_row_count))
summary.append("EDGE_BODY_START_TOTAL " + str(len(edges_body)))
summary.append("EDGE_WRITER_TOTAL " + str(len(edges_writer)))
summary.append("TOKEN_HITS_BODY_START_COUNT " + str(len(tokens_body)))
summary.append("TOKEN_HITS_WRITER_COUNT " + str(len(tokens_writer)))
summary.append("BODY_DIRECT_CALL_COUNT_E8 " + str(body_e8_count))
summary.append("BODY_DIRECT_JMP_COUNT_E9 " + str(body_e9_count))
summary.append("BODY_OTHER_DIRECT_WRITES_COUNT " + str(len(body_other_writes)))
summary.append("BODY_ROLE " + body_role)
summary.append("POS_ANCHOR " + hx(POS_ANCHOR_VA) + " EXPECTED " + fmt_bytes(POS_ANCHOR_EXPECTED) + " ACTUAL " + fmt_bytes(pos_actual) + " OK " + str(1 if pos_ok else 0))
summary.append("NEG_ANCHOR " + hx(NEG_ANCHOR_VA) + " ACTUAL " + fmt_bytes(neg_actual) + " NOP_OK " + str(1 if neg_ok else 0))
summary.append("FAKE_TOKEN " + hx(FAKE) + " COUNT " + str(len(fake_refs)) + " DIFFERS " + str(1 if fake_differs else 0))
summary.append("EVIDENCE_FILE_CR " + str(evidence_cr) + " BACKTICK " + str(evidence_bt))
summary.append("RESULT_FILE_CR " + str(result_cr) + " BACKTICK " + str(result_bt))
summary.append("OUTPUT_LF_ONLY 1")
summary_text = "\n".join(san(s) for s in summary) + "\n"
assert summary_text.count(chr(13)) == 0
assert summary_text.count(chr(96)) == 0
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write(summary_text)

pe_file.close()

print("VERDICT " + verdict)
print("RESULT " + RESULT + " rows=" + str(result_row_count) + " sha256=" + result_sha)
print("SUMMARY " + SUMMARY)
print("COUNTS write=%d read=%d other=%d fake=%d edges_body=%d edges_writer=%d body_e8=%d body_e9=%d" % (write_count, read_count, other_count, len(fake_refs), len(edges_body), len(edges_writer), body_e8_count, body_e9_count))
print("BODY start=%s end=%s rows=%d role=%s" % (hx(body_start) if body_start is not None else "UNRESOLVED", hx(body_end) if body_end is not None else "UNRESOLVED", body_row_count, body_role))
print("ANCHORS pos=%s neg_nop=%s target_opcode=%s target_disp=%s" % (str(1 if pos_ok else 0), str(1 if neg_ok else 0), str(1 if tsv_opcode_ok and pe_opcode_ok else 0), str(1 if tsv_disp_ok and pe_disp_ok else 0)))
print("FILE_STATS evidence_cr=%d evidence_bt=%d result_cr=%d result_bt=%d summary_cr=%d summary_bt=%d" % (evidence_cr, evidence_bt, result_cr, result_bt, summary_text.count(chr(13)), summary_text.count(chr(96))))
