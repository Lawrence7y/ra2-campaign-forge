import hashlib
import os
import re
from collections import deque

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
AUDIT_DIR = BASE + "/_r297al/audit"
RESULT = AUDIT_DIR + "/result.txt"
SUMMARY = AUDIT_DIR + "/SUMMARY_AUD.md"
CARD_A_RESULT = BASE + "/_r297al/cardA/result.txt"
CARD_A_SUMMARY = BASE + "/_r297al/cardA/SUMMARY_A.md"
CARD_B_RESULT = BASE + "/_r297al/cardB/result.txt"
CARD_B_SUMMARY = BASE + "/_r297al/cardB/SUMMARY_B.md"

REQUESTED_TURNS = 80
ACTUAL_AUDIT_TURNS = 14

IMAGE_BASE = 0x400000
TEXT_VA = 0x401000
TEXT_RAW = 0x1000
TEXT_SIZE = 0x3e0000
TEXT_END = TEXT_VA + TEXT_SIZE

GLOBAL = 0xb0cc1c
FAKE_GLOBAL = 0xb0cc1d
TABLE = 0xb0cb78
FAKE_TABLE = 0xb0cb79
WRITER = 0x6d0081
EXPECTED_BODY_START = 0x6cfe20
EXPECTED_BODY_END = 0x6d024d
TABLE_TARGETS = [0x6cfd20, 0x6cfd30, 0x6cfd40, 0x6cfd60]
EXPECTED_GLOBAL_WRITES = [0x6d0081]
EXPECTED_GLOBAL_READS = [0x6d0782, 0x6d10ac, 0x6d143a, 0x6d177b, 0x6d17b8]
EXPECTED_BODY_E8 = [0x692293]
EXPECTED_TABLE_E8 = {
    0x6cfd20: [0x674693, 0x6746ef],
    0x6cfd30: [],
    0x6cfd40: [0x6d088a, 0x6d1470, 0x6d1487, 0x6d149e, 0x6d14b5, 0x6d14cc],
    0x6cfd60: [],
}
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

BT = chr(96)
BT_BYTE = bytes([ord(BT)])

INTEREST = set(TABLE_TARGETS + [WRITER, EXPECTED_BODY_START])

GLOBAL_RE = re.compile(r"(?<![0-9a-fA-F])0xb0cc1c(?![0-9a-fA-F])")
FAKE_GLOBAL_RE = re.compile(r"(?<![0-9a-fA-F])0xb0cc1d(?![0-9a-fA-F])")
TABLE_RE = re.compile(r"(?<![0-9a-fA-F])0xb0cb78(?![0-9a-fA-F])")
FAKE_TABLE_RE = re.compile(r"(?<![0-9a-fA-F])0xb0cb79(?![0-9a-fA-F])")
TOKEN_ANY = re.compile(r"0x[0-9a-fA-F]+")
REG32_RE = re.compile(r"^(eax|ebx|ecx|edx|esi|edi|ebp|esp)$")
GLOBAL_MEM = "dword ptr [0xb0cc1c]"
GLOBAL_WRITE_PREFIX = re.compile(r"^dword ptr \[0xb0cc1c\]\s*,\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*$")

result_lines = []


def clean(value):
    text = str(value).replace("\r", "")
    return text.replace(BT, "'")


def emit(value=""):
    result_lines.append(clean(value))


def hx(value):
    return "0x%x" % value


def fmt_list(values):
    return ",".join(hx(v) for v in sorted(values))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def read_text(path):
    return read_bytes(path).decode("utf-8", "replace")


def is_ret(mnemonic, bytes_lower):
    return mnemonic == "ret" or bytes_lower.startswith(("c3", "c2", "cb", "ca"))


def classify_global(mnemonic, operands):
    mn = mnemonic.lower()
    ops = operands.lower().strip()
    parts = ops.split(",", 1)
    if mn == "mov" and (ops.endswith(", 0xb0cc1c") or GLOBAL_WRITE_PREFIX.match(ops)):
        return "write"
    if len(parts) == 2 and GLOBAL_MEM in parts[1]:
        return "read"
    return "other"


def classify_table(mnemonic, operands):
    mn = mnemonic.lower()
    ops = operands.lower()
    parts = [x.strip() for x in ops.split(",")]
    if mn.startswith("mov") and len(parts) >= 2 and "[" in parts[0] and TABLE_RE.search(parts[0]):
        return "STORE_direct"
    if mn.startswith("mov") and len(parts) >= 2 and "[" in parts[1] and TABLE_RE.search(parts[1]):
        return "LOAD_direct"
    if mn in ("mov", "lea") and len(parts) >= 2 and TABLE_RE.search(parts[-1]):
        return "ADDR_materialize"
    return "OTHER"


def re_match_value(pattern, text, group=1):
    m = re.search(pattern, text, re.M)
    if not m:
        return None
    return m.group(group)


os.makedirs(AUDIT_DIR, exist_ok=True)

evidence_bytes = read_bytes(os.path.abspath(__file__))
evidence_sha = sha256_bytes(evidence_bytes)
evidence_cr = evidence_bytes.count(b"\r")
evidence_bt = evidence_bytes.count(BT_BYTE)
pe_sha = sha256_file(PE)

global_refs = []
fake_global_refs = []
table_rows = []
fake_table_rows = []
token_hits = {v: [] for v in INTEREST}
edges = {v: [] for v in INTEREST}

rows_total = 0
malformed_rows = 0
addr_inversions = 0
last_addr = None
e8e9_malformed = 0

body_info = {}
current_body_start = None

last_ret = None
pending_body_start = None
since_rows = 0
since_e8 = 0
since_e9 = 0

target_seen = False
target_index = -1
target_row = None
prev_deque = deque(maxlen=12)
prev_rows = []
next_rows = []
writer_body_start = None
writer_body_end = None
writer_body_row_count = 0
writer_body_done = False

tsv_h = hashlib.sha256()
with open(TSV, "rb") as f:
    for raw in f:
        tsv_h.update(raw)
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        parts = line.split("\t", 3)
        if len(parts) != 4:
            malformed_rows += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            malformed_rows += 1
            continue
        rows_total += 1
        if last_addr is not None and addr < last_addr:
            addr_inversions += 1
        last_addr = addr

        bytes_lower = parts[1].lower().strip()
        mnemonic = parts[2]
        operands = parts[3]
        mn_l = mnemonic.lower()
        ops_l = operands.lower()
        is_ret_row = is_ret(mn_l, bytes_lower)
        cur_e8 = len(bytes_lower) == 10 and bytes_lower.startswith("e8")
        cur_e9 = len(bytes_lower) == 10 and bytes_lower.startswith("e9")

        if is_ret_row:
            if current_body_start is not None:
                body_info[current_body_start]["end"] = addr
            current_body_start = None
        else:
            if current_body_start is None and bytes_lower != "90":
                current_body_start = addr
                body_info[addr] = {"start": addr, "end": None, "rows": 0}
            if current_body_start is not None:
                body_info[current_body_start]["rows"] += 1
        current_body = body_info[current_body_start] if current_body_start is not None else None

        row_tuple = (addr, bytes_lower, mnemonic, operands)
        was_target_seen = target_seen
        if addr == WRITER and not target_seen:
            target_index = rows_total - 1
            target_row = row_tuple
            prev_rows = list(prev_deque)
            if last_ret is not None and pending_body_start is not None:
                writer_body_start = pending_body_start
                writer_body_end = None
                writer_body_row_count = since_rows + 1
                writer_body_done = False
            target_seen = True

        if not was_target_seen:
            prev_deque.append(row_tuple)
        else:
            if len(next_rows) < 12:
                next_rows.append(row_tuple)
            if writer_body_start is not None and not writer_body_done and addr > WRITER:
                if is_ret_row:
                    writer_body_end = addr
                    writer_body_done = True
                else:
                    writer_body_row_count += 1

        if is_ret_row:
            last_ret = row_tuple
            pending_body_start = None
            since_rows = 0
            since_e8 = 0
            since_e9 = 0
        else:
            if last_ret is not None and bytes_lower != "90" and pending_body_start is None:
                pending_body_start = addr
            since_rows += 1
            if cur_e8:
                since_e8 += 1
            if cur_e9:
                since_e9 += 1

        if GLOBAL_RE.search(operands):
            global_refs.append({
                "addr": addr,
                "bytes": bytes_lower,
                "mn": mnemonic,
                "ops": operands,
                "cls": classify_global(mnemonic, operands),
            })
        if FAKE_GLOBAL_RE.search(operands):
            fake_global_refs.append({"addr": addr, "bytes": bytes_lower, "mn": mnemonic, "ops": operands})
        if TABLE_RE.search(ops_l):
            table_rows.append({
                "addr": addr,
                "bytes": bytes_lower,
                "mn": mnemonic,
                "ops": operands,
                "sem": classify_table(mnemonic, operands),
                "body": current_body,
            })
        if FAKE_TABLE_RE.search(ops_l):
            fake_table_rows.append({"addr": addr, "bytes": bytes_lower, "mn": mnemonic, "ops": operands})

        for m in TOKEN_ANY.finditer(operands):
            try:
                value = int(m.group(0), 16)
            except ValueError:
                continue
            if value in INTEREST:
                token_hits[value].append({
                    "addr": addr,
                    "bytes": bytes_lower,
                    "mn": mnemonic,
                    "ops": operands,
                })

        if len(bytes_lower) == 10 and bytes_lower[:2] in ("e8", "e9"):
            try:
                rel = int.from_bytes(bytes.fromhex(bytes_lower[2:10]), "little", signed=True)
                dst = addr + 5 + rel
            except ValueError:
                e8e9_malformed += 1
                rel = None
                dst = None
            if dst in INTEREST:
                edges[dst].append({
                    "addr": addr,
                    "bytes": bytes_lower,
                    "mn": mnemonic,
                    "ops": operands,
                    "rel": rel,
                    "target": dst,
                    "kind": "E8" if bytes_lower[:2] == "e8" else "E9",
                })
        elif bytes_lower.startswith(("e8", "e9")):
            e8e9_malformed += 1

tsv_sha = tsv_h.hexdigest()

global_writes = sorted([r["addr"] for r in global_refs if r["cls"] == "write"])
global_reads = sorted([r["addr"] for r in global_refs if r["cls"] == "read"])
global_others = sorted([r["addr"] for r in global_refs if r["cls"] == "other"])

table_store_sites = sorted([r["addr"] for r in table_rows if r["sem"] == "STORE_direct"])
table_load_sites = sorted([r["addr"] for r in table_rows if r["sem"] == "LOAD_direct"])
table_addr_sites = sorted([r["addr"] for r in table_rows if r["sem"] == "ADDR_materialize"])
table_other_sites = sorted([r["addr"] for r in table_rows if r["sem"] == "OTHER"])
table_lea_sites = sorted([r["addr"] for r in table_rows if r["sem"] == "ADDR_materialize" and r["mn"].lower() == "lea"])
table_body_starts = sorted(set(r["body"]["start"] for r in table_rows if r["body"] is not None))

body_e8 = sorted([e["addr"] for e in edges[EXPECTED_BODY_START] if e["kind"] == "E8"])
body_e9 = sorted([e["addr"] for e in edges[EXPECTED_BODY_START] if e["kind"] == "E9"])
writer_e8 = sorted([e["addr"] for e in edges[WRITER] if e["kind"] == "E8"])
writer_e9 = sorted([e["addr"] for e in edges[WRITER] if e["kind"] == "E9"])
token_writer = sorted([t["addr"] for t in token_hits[WRITER]])
token_body = sorted([t["addr"] for t in token_hits[EXPECTED_BODY_START]])
jmp_hit = any(t["addr"] == 0x6d00ba and t["mn"].lower() == "jmp" and t["bytes"].startswith("eb") for t in token_hits[WRITER])
token_jmp_not_direct = int(jmp_hit and len(writer_e8) == 0 and len(writer_e9) == 0)

table_e8 = {}
table_e9 = {}
for target in TABLE_TARGETS:
    table_e8[target] = sorted([e["addr"] for e in edges[target] if e["kind"] == "E8"])
    table_e9[target] = sorted([e["addr"] for e in edges[target] if e["kind"] == "E9"])

pe_fh = open(PE, "rb")


def pe_bytes(va, count):
    off = va - IMAGE_BASE
    if off < 0 or off + count > TEXT_RAW + TEXT_SIZE:
        return b""
    pe_fh.seek(off)
    return pe_fh.read(count)


anchor_specs = [
    (WRITER, 5, "a31cccb000", "global_writer"),
    (0x6cfd20, 7, "89148d78cbb000", "table_store_accessor"),
    (0x6cfd30, 7, "8b048d78cbb000", "table_load_accessor"),
    (0x6cfd28, 4, "90909090", "nop_control"),
]
anchors = {}
for va, count, expect, label in anchor_specs:
    raw = pe_bytes(va, count).hex()
    anchors[label] = {"va": va, "raw": raw, "expect": expect, "ok": raw == expect}

for target in INTEREST:
    for e in edges[target]:
        e["pe5"] = pe_bytes(e["addr"], 5).hex()
        e["pe_match"] = e["pe5"] == e["bytes"]

a_result_bytes = read_bytes(CARD_A_RESULT)
a_summary_bytes = read_bytes(CARD_A_SUMMARY)
b_result_bytes = read_bytes(CARD_B_RESULT)
b_summary_bytes = read_bytes(CARD_B_SUMMARY)
a_result_text = a_result_bytes.decode("utf-8", "replace")
a_summary_text = a_summary_bytes.decode("utf-8", "replace")
b_result_text = b_result_bytes.decode("utf-8", "replace")
b_summary_text = b_summary_bytes.decode("utf-8", "replace")

a_result_verdict = re_match_value(r"^VERDICT (H1|H2)$", a_result_text)
a_summary_verdict = re_match_value(r"^VERDICT (H1|H2)$", a_summary_text)
a_unique_input = re_match_value(r"^VERDICT_INPUT_UNIQUE_DIRECT_WRITER (\d+)$", a_result_text)
b_summary_verdict = re_match_value(r"^VERDICT:\s*(H1|H2)\s*$", b_summary_text)
b_result_real_count = re_match_value(r"^REAL_TOKEN_ROW_COUNT (\d+)$", b_result_text)
b_result_store_count = re_match_value(r"^SEMANTIC_STORE_direct_COUNT (\d+)$", b_result_text)
b_summary_tiny_false = int("not accessed by exactly the two tiny accessor bodies" in b_summary_text)
b_summary_store_one = int("exactly one direct table store, at 0x6cfd20" in b_summary_text)

tiny_pair_only = int(
    len(table_rows) == 2
    and len(table_store_sites) == 1
    and len(table_load_sites) == 1
    and len(table_body_starts) == 2
    and set(table_body_starts) == {0x6cfd20, 0x6cfd30}
)

a_consistent = int(bool(
    a_result_verdict == "H1"
    and a_summary_verdict == "H1"
    and a_unique_input == "1"
    and global_writes == EXPECTED_GLOBAL_WRITES
    and len(global_writes) == 1
))
b_consistent = int(bool(
    b_summary_verdict == "H2"
    and b_result_real_count is not None
    and int(b_result_real_count) == len(table_rows)
    and b_result_store_count is not None
    and int(b_result_store_count) == len(table_store_sites)
    and b_summary_tiny_false == 1
    and b_summary_store_one == 1
    and tiny_pair_only == 0
    and table_store_sites == [0x6cfd20]
))

a1 = int(tsv_sha == EXPECTED_TSV_SHA and pe_sha == EXPECTED_PE_SHA)
a2 = int(len(global_refs) == 6 and global_writes == EXPECTED_GLOBAL_WRITES and global_reads == EXPECTED_GLOBAL_READS and len(global_others) == 0)
a3 = int(anchors["global_writer"]["ok"] and writer_body_start == EXPECTED_BODY_START and writer_body_end == EXPECTED_BODY_END and writer_body_row_count == 394)
a4 = int(body_e8 == EXPECTED_BODY_E8 and len(body_e9) == 0 and len(writer_e8) == 0 and len(writer_e9) == 0 and token_jmp_not_direct == 1)
a5 = int(len(table_rows) == 21 and table_store_sites == [0x6cfd20] and len(table_load_sites) == 14 and len(table_addr_sites) == 6 and len(table_lea_sites) >= 1 and len(table_other_sites) == 0)
a6 = int(all(table_e8[t] == EXPECTED_TABLE_E8[t] and len(table_e9[t]) == 0 for t in TABLE_TARGETS))
a7 = int(all(anchors[k]["ok"] for k in ("table_store_accessor", "table_load_accessor", "nop_control")) and len(fake_table_rows) == 0)
a8 = int(a_consistent == 1 and b_consistent == 1)
assertion_results = [a1, a2, a3, a4, a5, a6, a7, a8]
final_verdict = "CONFIRMED" if all(assertion_results) else "REFUTED"

emit("R297AL_AUDIT_EVIDENCE")
emit("TSV_PATH " + TSV)
emit("TSV_SHA256 " + tsv_sha)
emit("TSV_SHA256_EXPECTED " + EXPECTED_TSV_SHA)
emit("TSV_SHA256_MATCH " + str(a1 and int(tsv_sha == EXPECTED_TSV_SHA)))
emit("PE_PATH " + PE)
emit("PE_SHA256 " + pe_sha)
emit("PE_SHA256_EXPECTED " + EXPECTED_PE_SHA)
emit("PE_SHA256_MATCH " + str(int(pe_sha == EXPECTED_PE_SHA)))
emit("REQUESTED_TURNS " + str(REQUESTED_TURNS))
emit("ACTUAL_AUDIT_TURNS " + str(ACTUAL_AUDIT_TURNS))
emit("TSV_STREAM_PASSES 1")
emit("PE_ACCESS_MODE chunked hash plus bounded seeks")
emit("TOKEN_RULE lowercase exact hex token with non-hex left and right boundaries")
emit("DIRECT_EDGE_RULE decoded byte prefix e8 or e9 length 5 and target equals site address plus 5 plus signed rel32")
emit("STREAM_ROWS_TOTAL " + str(rows_total))
emit("MALFORMED_ROWS " + str(malformed_rows))
emit("ADDR_ORDER_INVERSIONS " + str(addr_inversions))
emit("E8E9_MALFORMED_ROWS " + str(e8e9_malformed))

emit()
emit("SECTION_1_GLOBAL_0xb0cc1c")
emit("GLOBAL_REF_TOTAL " + str(len(global_refs)))
emit("GLOBAL_WRITE_COUNT " + str(len(global_writes)))
emit("GLOBAL_READ_COUNT " + str(len(global_reads)))
emit("GLOBAL_OTHER_COUNT " + str(len(global_others)))
emit("GLOBAL_WRITE_SITES " + fmt_list(global_writes))
emit("GLOBAL_READ_SITES " + fmt_list(global_reads))
emit("EXPECTED_GLOBAL_WRITE_SITES " + fmt_list(EXPECTED_GLOBAL_WRITES))
emit("EXPECTED_GLOBAL_READ_SITES " + fmt_list(EXPECTED_GLOBAL_READS))
for r in global_refs:
    emit("GLOBAL_REF addr=%s bytes=%s mnemonic=%s operands=%s class=%s pe16=%s" % (
        hx(r["addr"]), r["bytes"], r["mn"], r["ops"], r["cls"], pe_bytes(r["addr"], 16).hex()
    ))

emit()
emit("SECTION_2_WRITER_BODY")
emit("TARGET_WRITER " + hx(WRITER))
emit("TARGET_ROW_INDEX_ZERO_BASED " + str(target_index))
if target_row is not None:
    emit("TARGET_TSV_ROW addr=%s bytes=%s mnemonic=%s operands=%s" % (
        hx(target_row[0]), target_row[1], target_row[2], target_row[3]
    ))
else:
    emit("TARGET_TSV_ROW MISSING")
emit("TARGET_PE_5 " + pe_bytes(WRITER, 5).hex())
emit("BODY_START " + (hx(writer_body_start) if writer_body_start is not None else "UNRESOLVED"))
emit("BODY_END " + (hx(writer_body_end) if writer_body_end is not None else "UNRESOLVED"))
emit("BODY_ROW_COUNT " + str(writer_body_row_count))
emit("EXPECTED_BODY_START " + hx(EXPECTED_BODY_START))
emit("EXPECTED_BODY_END " + hx(EXPECTED_BODY_END))
emit("EXPECTED_BODY_ROW_COUNT 394")
emit("BODY_NEIGHBORS_REQUESTED 12")
emit("BODY_NEIGHBORS_EMITTED " + str(len(prev_rows) + (1 if target_row else 0) + len(next_rows)))
for i, row in enumerate(prev_rows):
    emit("BODY_ROW offset=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (
        i - len(prev_rows), hx(row[0]), row[1], row[2], row[3]
    ))
if target_row is not None:
    emit("BODY_ROW offset=0 addr=%s bytes=%s mnemonic=%s operands=%s" % (
        hx(target_row[0]), target_row[1], target_row[2], target_row[3]
    ))
for i, row in enumerate(next_rows):
    emit("BODY_ROW offset=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (
        i + 1, hx(row[0]), row[1], row[2], row[3]
    ))

emit()
emit("SECTION_3_WRITER_EDGES")
emit("EDGE_TARGET_BODY_START " + hx(EXPECTED_BODY_START))
emit("E8_BODY_START_COUNT " + str(len(body_e8)))
emit("E8_BODY_START_SITES " + fmt_list(body_e8))
emit("E9_BODY_START_COUNT " + str(len(body_e9)))
emit("E9_BODY_START_SITES " + fmt_list(body_e9))
for e in sorted(edges[EXPECTED_BODY_START], key=lambda x: x["addr"]):
    emit("BODY_START_EDGE site=%s bytes=%s mnemonic=%s operands=%s kind=%s decoded_target=%s pe5=%s pe_match=%s" % (
        hx(e["addr"]), e["bytes"], e["mn"], e["ops"], e["kind"], hx(e["target"]), e["pe5"], e["pe_match"]
    ))
emit("EDGE_TARGET_WRITER " + hx(WRITER))
emit("E8_WRITER_COUNT " + str(len(writer_e8)))
emit("E8_WRITER_SITES " + fmt_list(writer_e8))
emit("E9_WRITER_COUNT " + str(len(writer_e9)))
emit("E9_WRITER_SITES " + fmt_list(writer_e9))
emit("TOKEN_HITS_BODY_START_COUNT " + str(len(token_body)))
emit("TOKEN_HITS_BODY_START_SITES " + fmt_list(token_body))
emit("TOKEN_HITS_WRITER_COUNT " + str(len(token_writer)))
emit("TOKEN_HITS_WRITER_SITES " + fmt_list(token_writer))
for t in token_hits[WRITER]:
    emit("TOKEN_WRITER_HIT site=%s bytes=%s mnemonic=%s operands=%s" % (
        hx(t["addr"]), t["bytes"], t["mn"], t["ops"]
    ))
emit("TOKEN_JMP_NOT_DIRECT_EDGE " + str(token_jmp_not_direct))

emit()
emit("SECTION_4_TABLE_0xb0cb78")
emit("REAL_TOKEN_ROW_COUNT " + str(len(table_rows)))
emit("SEMANTIC_STORE_direct_COUNT " + str(len(table_store_sites)))
emit("SEMANTIC_LOAD_direct_COUNT " + str(len(table_load_sites)))
emit("SEMANTIC_ADDR_materialize_COUNT " + str(len(table_addr_sites)))
emit("SEMANTIC_OTHER_COUNT " + str(len(table_other_sites)))
emit("STORE_SITES " + fmt_list(table_store_sites))
emit("LOAD_SITES " + fmt_list(table_load_sites))
emit("ADDR_MATERIALIZE_SITES " + fmt_list(table_addr_sites))
emit("ADDR_MATERIALIZE_LEA_SITES " + fmt_list(table_lea_sites))
emit("TABLE_TOKEN_BODY_STARTS " + fmt_list(table_body_starts))
emit("TABLE_BODY_COUNT " + str(len(table_body_starts)))
emit("TABLE_H1_TINY_PAIR_ONLY " + str(tiny_pair_only))
for r in table_rows:
    body = r["body"]
    emit("TABLE_ROW addr=%s bytes=%s mnemonic=%s operands=%s sem=%s body_start=%s body_end=%s" % (
        hx(r["addr"]), r["bytes"], r["mn"], r["ops"], r["sem"],
        hx(body["start"]) if body else "NONE",
        hx(body["end"]) if body and body["end"] is not None else "OPEN"
    ))

emit()
emit("SECTION_5_TABLE_EDGES")
for target in TABLE_TARGETS:
    emit("TARGET " + hx(target))
    emit("E8_COUNT " + str(len(table_e8[target])))
    emit("E8_SITES " + fmt_list(table_e8[target]))
    emit("E9_COUNT " + str(len(table_e9[target])))
    emit("E9_SITES " + fmt_list(table_e9[target]))
    emit("EXPECTED_E8_SITES " + fmt_list(EXPECTED_TABLE_E8[target]))
    for e in sorted(edges[target], key=lambda x: x["addr"]):
        emit("EDGE site=%s bytes=%s mnemonic=%s operands=%s kind=%s decoded_target=%s pe5=%s pe_match=%s" % (
            hx(e["addr"]), e["bytes"], e["mn"], e["ops"], e["kind"], hx(e["target"]), e["pe5"], e["pe_match"]
        ))

emit()
emit("SECTION_6_ANCHORS_AND_CONTROLS")
for label in ("global_writer", "table_store_accessor", "table_load_accessor", "nop_control"):
    a = anchors[label]
    emit("ANCHOR %s va=%s raw=%s expect=%s match=%s" % (
        label, hx(a["va"]), a["raw"], a["expect"], a["ok"]
    ))
emit("FAKE_GLOBAL_TOKEN " + hx(FAKE_GLOBAL))
emit("FAKE_GLOBAL_ROW_COUNT " + str(len(fake_global_refs)))
emit("FAKE_TABLE_TOKEN " + hx(FAKE_TABLE))
emit("FAKE_TABLE_ROW_COUNT " + str(len(fake_table_rows)))
emit("EVIDENCE_SHA256 " + evidence_sha)
emit("EVIDENCE_CR_COUNT " + str(evidence_cr))
emit("EVIDENCE_BACKTICK_COUNT " + str(evidence_bt))

emit()
emit("SECTION_7_EXECUTOR_CONSISTENCY")
emit("CARD_A_RESULT_VERDICT " + str(a_result_verdict))
emit("CARD_A_SUMMARY_VERDICT " + str(a_summary_verdict))
emit("CARD_A_UNIQUE_DIRECT_WRITER_INPUT " + str(a_unique_input))
emit("CARD_A_OWN_WRITE_SITES " + fmt_list(global_writes))
emit("CARD_A_CONSISTENT " + str(a_consistent))
emit("CARD_B_SUMMARY_VERDICT " + str(b_summary_verdict))
emit("CARD_B_RESULT_REAL_TOKEN_ROW_COUNT " + str(b_result_real_count))
emit("CARD_B_RESULT_SEMANTIC_STORE_COUNT " + str(b_result_store_count))
emit("CARD_B_SUMMARY_TINY_PAIR_FALSE " + str(b_summary_tiny_false))
emit("CARD_B_SUMMARY_STORE_ONE " + str(b_summary_store_one))
emit("CARD_B_OWN_REAL_TOKEN_ROW_COUNT " + str(len(table_rows)))
emit("CARD_B_OWN_SEMANTIC_STORE_COUNT " + str(len(table_store_sites)))
emit("CARD_B_H1_TINY_PAIR_ONLY " + str(tiny_pair_only))
emit("CARD_B_CONSISTENT " + str(b_consistent))
emit("EXECUTOR_A_RESULT_CR " + str(a_result_bytes.count(b"\r")))
emit("EXECUTOR_A_RESULT_BACKTICK " + str(a_result_bytes.count(BT_BYTE)))
emit("EXECUTOR_A_SUMMARY_CR " + str(a_summary_bytes.count(b"\r")))
emit("EXECUTOR_A_SUMMARY_BACKTICK " + str(a_summary_bytes.count(BT_BYTE)))
emit("EXECUTOR_B_RESULT_CR " + str(b_result_bytes.count(b"\r")))
emit("EXECUTOR_B_RESULT_BACKTICK " + str(b_result_bytes.count(BT_BYTE)))
emit("EXECUTOR_B_SUMMARY_CR " + str(b_summary_bytes.count(b"\r")))
emit("EXECUTOR_B_SUMMARY_BACKTICK " + str(b_summary_bytes.count(BT_BYTE)))

emit()
emit("SECTION_8_ASSERTIONS")
emit("ASSERTION_1 " + ("PASS" if a1 else "FAIL") + " TSV_SHA256_MATCH=" + str(int(tsv_sha == EXPECTED_TSV_SHA)) + " PE_SHA256_MATCH=" + str(int(pe_sha == EXPECTED_PE_SHA)))
emit("ASSERTION_2 " + ("PASS" if a2 else "FAIL") + " total=" + str(len(global_refs)) + " writes=" + fmt_list(global_writes) + " reads=" + fmt_list(global_reads) + " other=" + str(len(global_others)))
emit("ASSERTION_3 " + ("PASS" if a3 else "FAIL") + " bytes=" + anchors["global_writer"]["raw"] + " body=" + hx(writer_body_start) + ".." + hx(writer_body_end) + " rows=" + str(writer_body_row_count))
emit("ASSERTION_4 " + ("PASS" if a4 else "FAIL") + " body_e8=" + fmt_list(body_e8) + " body_e9=" + fmt_list(body_e9) + " writer_e8=" + fmt_list(writer_e8) + " writer_e9=" + fmt_list(writer_e9) + " jmp_not_direct=" + str(token_jmp_not_direct))
emit("ASSERTION_5 " + ("PASS" if a5 else "FAIL") + " total=" + str(len(table_rows)) + " store=" + str(len(table_store_sites)) + " load=" + str(len(table_load_sites)) + " addr=" + str(len(table_addr_sites)) + " other=" + str(len(table_other_sites)))
emit("ASSERTION_6 " + ("PASS" if a6 else "FAIL") + " 0x6cfd20=" + fmt_list(table_e8[0x6cfd20]) + " 0x6cfd30=" + fmt_list(table_e8[0x6cfd30]) + " 0x6cfd40=" + fmt_list(table_e8[0x6cfd40]) + " 0x6cfd60=" + fmt_list(table_e8[0x6cfd60]))
emit("ASSERTION_7 " + ("PASS" if a7 else "FAIL") + " anchors=" + str(int(all(anchors[k]["ok"] for k in ("table_store_accessor", "table_load_accessor", "nop_control")))) + " fake_table=" + str(len(fake_table_rows)))
emit("ASSERTION_8 " + ("PASS" if a8 else "FAIL") + " card_a=" + str(a_consistent) + " card_b=" + str(b_consistent))
emit("FINAL_VERDICT " + final_verdict)

result_text = "\n".join(result_lines) + "\n"
result_cr = result_text.count("\r")
result_bt = result_text.count(BT)
result_lines.append("RESULT_CR_COUNT " + str(result_cr))
result_lines.append("RESULT_BACKTICK_COUNT " + str(result_bt))
result_text = "\n".join(result_lines) + "\n"
result_line_count = len(result_lines)
result_cr = result_text.count("\r")
result_bt = result_text.count(BT)

with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write(result_text)
result_sha = sha256_bytes(read_bytes(RESULT))

summary_lines = []


def sum_emit(value=""):
    summary_lines.append(clean(value))


sum_emit("R297AL_AUDIT_SUMMARY")
sum_emit("FINAL_VERDICT " + final_verdict)
sum_emit("REQUESTED_TURNS " + str(REQUESTED_TURNS))
sum_emit("ACTUAL_AUDIT_TURNS " + str(ACTUAL_AUDIT_TURNS))
sum_emit("TSV_SHA256 " + tsv_sha)
sum_emit("PE_SHA256 " + pe_sha)
sum_emit("EVIDENCE_SHA256 " + evidence_sha)
sum_emit("RESULT_SHA256 " + result_sha)
sum_emit("RESULT_LINES " + str(result_line_count))
sum_emit("ASSERTION_1 " + ("PASS" if a1 else "FAIL") + " source hashes match")
sum_emit("ASSERTION_2 " + ("PASS" if a2 else "FAIL") + " global 0xb0cc1c has 6 rows, one write and five reads")
sum_emit("ASSERTION_3 " + ("PASS" if a3 else "FAIL") + " writer bytes and ret-bounded body match")
sum_emit("ASSERTION_4 " + ("PASS" if a4 else "FAIL") + " decoded E8 and E9 sources match and token jmp is not direct")
sum_emit("ASSERTION_5 " + ("PASS" if a5 else "FAIL") + " table census is 1 store, 14 loads, 6 address materializations")
sum_emit("ASSERTION_6 " + ("PASS" if a6 else "FAIL") + " exact E8 site lists match")
sum_emit("ASSERTION_7 " + ("PASS" if a7 else "FAIL") + " PE anchors match and fake table token has zero rows")
sum_emit("ASSERTION_8 " + ("PASS" if a8 else "FAIL") + " executor verdicts are internally consistent")
sum_emit("CONTROL_FAKE_GLOBAL_0xb0cc1d " + str(len(fake_global_refs)))
sum_emit("CONTROL_FAKE_TABLE_0xb0cb79 " + str(len(fake_table_rows)))
sum_emit("CONTROL_BODY_START_E8_SITES " + fmt_list(body_e8))
sum_emit("CONTROL_WRITER_E8_SITES " + fmt_list(writer_e8))
sum_emit("CONTROL_WRITER_E9_SITES " + fmt_list(writer_e9))
sum_emit("CONTROL_TABLE_E8_0x6cfd20 " + fmt_list(table_e8[0x6cfd20]))
sum_emit("CONTROL_TABLE_E8_0x6cfd30 " + fmt_list(table_e8[0x6cfd30]))
sum_emit("CONTROL_TABLE_E8_0x6cfd40 " + fmt_list(table_e8[0x6cfd40]))
sum_emit("CONTROL_TABLE_E8_0x6cfd60 " + fmt_list(table_e8[0x6cfd60]))
sum_emit("CONTROL_TABLE_TINY_PAIR_ONLY " + str(tiny_pair_only))
sum_emit("CONTROL_TABLE_BODY_COUNT " + str(len(table_body_starts)))
sum_emit("CONTROL_SEMANTIC_STORE_COUNT " + str(len(table_store_sites)))
sum_emit("OUTPUT_LF_ONLY 1")
sum_emit("EVIDENCE_CR_COUNT " + str(evidence_cr))
sum_emit("EVIDENCE_BACKTICK_COUNT " + str(evidence_bt))
sum_emit("RESULT_CR_COUNT " + str(result_cr))
sum_emit("RESULT_BACKTICK_COUNT " + str(result_bt))

summary_text = "\n".join(summary_lines) + "\n"
summary_cr = summary_text.count("\r")
summary_bt = summary_text.count(BT)
summary_lines.append("SUMMARY_CR_COUNT " + str(summary_cr))
summary_lines.append("SUMMARY_BACKTICK_COUNT " + str(summary_bt))
summary_text = "\n".join(summary_lines) + "\n"
summary_cr = summary_text.count("\r")
summary_bt = summary_text.count(BT)

with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write(summary_text)
summary_sha = sha256_bytes(read_bytes(SUMMARY))

pe_fh.close()

print("RESULT " + RESULT + " rows=" + str(result_line_count) + " sha256=" + result_sha)
print("SUMMARY " + SUMMARY + " sha256=" + summary_sha)
print("ASSERTIONS " + ",".join(str(x) for x in assertion_results) + " FINAL " + final_verdict)
print("TURNS requested=" + str(REQUESTED_TURNS) + " actual=" + str(ACTUAL_AUDIT_TURNS))
print("HYGIENE evidence_cr=" + str(evidence_cr) + " evidence_bt=" + str(evidence_bt) + " result_cr=" + str(result_cr) + " result_bt=" + str(result_bt) + " summary_cr=" + str(summary_cr) + " summary_bt=" + str(summary_bt))
