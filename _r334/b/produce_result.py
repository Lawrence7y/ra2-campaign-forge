#!/usr/bin/env python3
# R334-B: one-pass static provenance check.
# Reads insn.tsv exactly once (binary streaming), gamemd.exe once into bytes for
# pefile plus raw32 anchors, and symbols.json once. No whole-text Capstone detail.
import os
import re
import sys
import hashlib
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM_PATH = os.path.join(ROOT, "out/reverse/symbols.json")
OUT_PATH = os.path.join(ROOT, "_r334/b/result.txt")

WRITER_GLOBAL = {0x7cf778: 0x87c584, 0x7cf6ca: 0xb78b9c}
FAKE_INSN = 0x7ffffff0
FAKE_GLOBAL = 0x7ffffff4
IMAGE_BASE = 0x400000
REQUESTED_TURNS = 80
HARNESS_TURNS = os.environ.get("HARNESS_TURNS", "UNKNOWN")
OVERTIME = os.environ.get("OVERTIME", "NO")

REG32_RE = re.compile(r"^(eax|ebx|ecx|edx|esi|edi|ebp|esp)$", re.I)
REGANY_RE = re.compile(r"^(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp|al|ah|bl|bh|cl|ch|dl|dh)$", re.I)
STACK_REG_RE = re.compile(r"\b(?:esp|ebp|sp|bp)\b", re.I)
HEX_TOKEN_RE = re.compile(r"(?:0x)?([0-9a-fA-F]{4,8})\b")
IMPLICIT_STACK_MNEM = {
    "push", "pop", "pushad", "popad", "pushfd", "popfd", "enter", "leave",
    "pusha", "popa", "pushf", "popf",
}
READ_ONLY_MNEM = {"cmp", "test", "push", "jmp", "call", "ret", "retn", "retf", "nop", "int", "int3", "bt"}
MODIFY_MNEM = {
    "mov", "movzx", "movsx", "lea", "add", "sub", "and", "or", "xor", "not",
    "neg", "inc", "dec", "shl", "shr", "sal", "sar", "rol", "ror", "rcl",
    "rcr", "btc", "btr", "bts", "cmpxchg", "xadd", "xchg", "imul", "mul",
    "div", "idiv", "sete", "setne", "setz", "setnz", "setl", "setg", "setle",
    "setge", "seta", "setb", "setae", "setbe", "sets", "setns", "seto", "setno",
}
IMPLICIT_EAX_MNEM = {"mul", "div", "idiv", "cbw", "cwde", "cdq", "stosd", "lodsd", "scasd", "cmpsd"}
CMP_EAX_MNEM = {"cmpxchg", "xadd"}

L = []


def clean(s):
    s = str(s)
    s = s.replace("\r", " ").replace("\n", "\\n").replace("`", "'")
    return s.encode("ascii", "replace").decode("ascii")


def emit(s=""):
    L.append(clean(s))


def hx(a):
    return "0x%08x" % a


def addr_token_re(addr):
    return re.compile(r"(?<![0-9A-Fa-f])(?:0x)?%x(?![0-9A-Fa-f])" % addr)


FAKE_RE = addr_token_re(FAKE_INSN)


def row_text(r):
    return "%s\t%s\t%s\t%s" % (hx(r["addr"]), r["bytes"], r["mnem"], r["ops"])


def direct_target(op):
    if "[" in op or "]" in op or "*" in op:
        return None
    m = HEX_TOKEN_RE.search(op)
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None


def split_ops(ops):
    return [p.strip() for p in ops.split(",")] if ops.strip() else []


def exact_reg(operand):
    operand = operand.strip()
    m = REGANY_RE.match(operand)
    return m.group(1).lower() if m else None


def first_dest_reg(row):
    ops = split_ops(row["ops"])
    if not ops:
        return None
    return exact_reg(ops[0])


def writes_register(row, reg):
    reg = reg.lower()
    m = row["mnem"].lower()
    ops = split_ops(row["ops"])
    if m in {"cmp", "test", "push", "jmp", "call", "ret", "retn", "retf", "nop", "int", "int3"}:
        return False
    if first_dest_reg(row) == reg:
        return True
    if m in IMPLICIT_EAX_MNEM and reg in ("eax", "ax", "al", "edx", "dx", "dl"):
        return True
    if m in CMP_EAX_MNEM and reg == "eax" and any(exact_reg(o) == "eax" for o in ops):
        return True
    if m == "xchg" and any(exact_reg(o) == reg for o in ops):
        return True
    return False


def is_stack_derived_write(row):
    m = row["mnem"].lower()
    ops = split_ops(row["ops"])
    if m in IMPLICIT_STACK_MNEM:
        return True
    d = first_dest_reg(row)
    if d and d in ("esp", "ebp", "sp", "bp") and m not in READ_ONLY_MNEM:
        return True
    if d and any(STACK_REG_RE.search(o) for o in ops[1:]):
        return True
    if m == "xchg" and any(exact_reg(o) in ("esp", "ebp", "sp", "bp") for o in ops):
        return True
    return False


def source_reg_of(row):
    ops = split_ops(row["ops"])
    if len(ops) < 2:
        return "UNKNOWN"
    r = exact_reg(ops[-1])
    return r if r else "UNKNOWN"


def global_ref_class(row, addr):
    m = row["mnem"].lower()
    ops = split_ops(row["ops"])
    pat = addr_token_re(addr)
    hit = [i for i, op in enumerate(ops) if pat.search(op)]
    if not hit:
        return None
    if m == "lea":
        return "ADDRESS_ONLY"
    if m in READ_ONLY_MNEM:
        return "READ"
    if 0 in hit and m in MODIFY_MNEM:
        if m == "xchg":
            return "READ_WRITE"
        return "WRITE"
    if 0 in hit and len(hit) > 1:
        return "READ_WRITE"
    if min(hit) > 0:
        return "READ"
    return "ACCESS"


def global_hits_in_rows(rows):
    out = []
    for r in rows:
        for waddr, gaddr in WRITER_GLOBAL.items():
            cls = global_ref_class(r, gaddr)
            if cls:
                out.append((gaddr, cls, r))
    return out


def last_n(rows, pred, n=5):
    got = []
    for r in rows:
        if pred(r):
            got.append(r)
    return got[-n:]


# ---------------- single TSV pass ----------------
sha_tsv = hashlib.sha256()
physical_rows = 0
parse_failures = 0
writer_rows = {a: [] for a in WRITER_GLOBAL}
call_rows = []
fake_ref_rows = []
segment = []
last_ret_row = None
bodies = {}
writer_body = {}
ret_mnems = {"ret", "retn", "retf"}

with open(TSV, "rb") as fh:
    for raw in fh:
        physical_rows += 1
        sha_tsv.update(raw)
        line = raw.decode("ascii", "replace").rstrip("\r\n")
        parts = line.split("\t")
        if len(parts) != 4:
            parse_failures += 1
            continue
        a_s, b_s, m_s, o_s = parts
        try:
            a = int(a_s, 16)
            bcheck = b_s.replace(" ", "").replace("\t", "")
            if not bcheck:
                raise ValueError("empty bytes")
            int(bcheck, 16)
            if len(bcheck) % 2:
                raise ValueError("odd byte length")
        except ValueError:
            parse_failures += 1
            continue
        m = m_s.strip().lower()
        if not m:
            parse_failures += 1
            continue
        r = {"addr": a, "bytes": b_s, "mnem": m, "ops": o_s}

        if any(FAKE_RE.search(o_s) for o_s in [o_s]):
            fake_ref_rows.append(r)

        if a in WRITER_GLOBAL:
            writer_rows[a].append(r)

        if m == "call":
            t = direct_target(o_s)
            if t is not None:
                call_rows.append((r, t))

        segment.append(r)
        if m in ret_mnems:
            writers_here = sorted({rr["addr"] for rr in segment if rr["addr"] in WRITER_GLOBAL})
            if writers_here:
                key = (segment[0]["addr"], segment[-1]["addr"])
                if key not in bodies:
                    bodies[key] = {
                        "id": "B%d" % (len(bodies) + 1),
                        "entry": segment[0]["addr"],
                        "last": segment[-1]["addr"],
                        "rows": list(segment),
                        "prev_ret": last_ret_row,
                        "has_ret": True,
                        "writers": [],
                    }
                for wa in writers_here:
                    if wa not in bodies[key]["writers"]:
                        bodies[key]["writers"].append(wa)
                    writer_body[wa] = key
            last_ret_row = r
            segment = []

# EOF tail if any writer lacked a following ret
if segment and any(rr["addr"] in WRITER_GLOBAL for rr in segment):
    writers_here = sorted({rr["addr"] for rr in segment if rr["addr"] in WRITER_GLOBAL})
    key = (segment[0]["addr"], segment[-1]["addr"])
    if key not in bodies:
        bodies[key] = {
            "id": "B%d" % (len(bodies) + 1),
            "entry": segment[0]["addr"],
            "last": segment[-1]["addr"],
            "rows": list(segment),
            "prev_ret": last_ret_row,
            "has_ret": False,
            "writers": [],
        }
    for wa in writers_here:
        if wa not in bodies[key]["writers"]:
            bodies[key]["writers"].append(wa)
        writer_body[wa] = key

# ---------------- one PE read: bytes, hash, pefile anchors ----------------
with open(PE_PATH, "rb") as pf:
    pe_bytes = pf.read()
sha_pe = hashlib.sha256(pe_bytes).hexdigest()
pe = pefile.PE(data=pe_bytes, fast_load=False)


def read_raw32(rva):
    try:
        sec = pe.get_section_by_rva(rva)
    except Exception:
        sec = None
    if sec is None:
        return "UNAVAILABLE", "NO_SECTION", None
    try:
        name = sec.Name.decode("ascii", "replace").rstrip("\x00")
    except Exception:
        name = "?"
    if not name:
        name = "?"
    delta = rva - sec.VirtualAddress
    if sec.PointerToRawData == 0:
        return "UNAVAILABLE", name + ":NO_RAW_POINTER", name
    if delta < 0 or delta + 8 > sec.SizeOfRawData:
        return "UNAVAILABLE", name + ":RAW_OOB", name
    off = sec.PointerToRawData + delta
    data = pe_bytes[off:off + 8]
    if len(data) != 8:
        return "UNAVAILABLE", name + ":RAW_SHORT", name
    return data.hex(), name + ":RAW_OK", name


def anchor_info(va):
    rva = va - IMAGE_BASE
    raw, status, secname = read_raw32(rva)
    dwords = ""
    if raw != "UNAVAILABLE":
        b = bytes.fromhex(raw)
        dwords = "0x%08x,0x%08x" % (int.from_bytes(b[0:4], "little"), int.from_bytes(b[4:8], "little"))
    return {"va": va, "rva": rva, "raw": raw, "status": status, "section": secname, "dwords": dwords}


anchors = {}
for va in [0x87c584, 0xb78b9c, 0x7cf778, 0x7cf6ca]:
    anchors[va] = anchor_info(va)
body_entry_anchors = {}
for key in sorted(bodies):
    ent = bodies[key]["entry"]
    body_entry_anchors[ent] = anchor_info(ent)
fake_anchor = anchor_info(FAKE_GLOBAL)

# ---------------- one symbols.json read ----------------
with open(SYM_PATH, "r", encoding="utf-8", errors="replace") as sf:
    sym_text = sf.read()
sym_lines = sym_text.splitlines()


def sym_hits(addr):
    pat = addr_token_re(addr)
    hits = []
    for i, line in enumerate(sym_lines, 1):
        if pat.search(line):
            hits.append((i, line.strip()))
    return hits


# ---------------- classify bodies/calls/verdict ----------------
for key in sorted(bodies):
    body = bodies[key]
    all_calls = [r for r in body["rows"] if r["mnem"].startswith("call")]
    direct = []
    for r in all_calls:
        t = direct_target(r["ops"])
        if t is not None:
            direct.append((t, r))
    body["all_calls"] = all_calls
    body["direct_calls"] = direct
    body["global_refs"] = global_hits_in_rows(body["rows"])
    incoming = []
    for cr, t in call_rows:
        if body["entry"] <= t <= body["last"]:
            incoming.append((t, cr))
    body["incoming_calls"] = incoming

# symbol hits for direct call targets in bodies (for H1/H3 classification)
call_target_symbols = {}
for key in sorted(bodies):
    for t, r in bodies[key]["direct_calls"]:
        if t not in call_target_symbols:
            call_target_symbols[t] = sym_hits(t)

ALLOC_KEYS = ["malloc", "calloc", "realloc", "HeapAlloc", "GlobalAlloc", "LocalAlloc",
              "RtlAllocate", "VirtualAlloc", "operator new", "new[]", " new("]
CONFIG_KEYS = ["GetPrivateProfile", "WritePrivateProfile", "RegQuery", "RegOpen",
               "ReadFile", "CreateFile", "fopen", "LoadLibrary", "GetProcAddress",
               "Config", "IniFile", "GetSystemMetrics"]
named_calls = []
for t, hits in call_target_symbols.items():
    text = " ".join(line for _, line in hits)
    if any(k.lower() in text.lower() for k in ALLOC_KEYS + CONFIG_KEYS):
        named_calls.append((t, hits))

# Per-writer traces and source classification.
writer_trace = {}
source_regs = {}
last_source_write = {}
for wa in sorted(WRITER_GLOBAL):
    key = writer_body.get(wa)
    if key is None:
        writer_trace[wa] = {"found": False}
        continue
    body = bodies[key]
    rows = body["rows"]
    idx = None
    for i, r in enumerate(rows):
        if r["addr"] == wa:
            idx = i
            break
    before = rows[:idx] if idx is not None else []
    wrow = writer_rows[wa][0] if writer_rows[wa] else None
    src = source_reg_of(wrow) if wrow else "UNKNOWN"
    source_regs[wa] = src
    if src != "UNKNOWN":
        sw = last_n(before, lambda r, s=src: writes_register(r, s), 5)
    else:
        sw = []
    eaxw = last_n(before, lambda r: writes_register(r, "eax"), 5)
    stackw = last_n(before, is_stack_derived_write, 5)
    writer_trace[wa] = {
        "found": True,
        "row": wrow,
        "body": key,
        "src": src,
        "src_writes": sw,
        "eax_writes": eaxw,
        "stack_writes": stackw,
    }
    if sw:
        last_source_write[wa] = sw[-1]

plain_store = True
all_body_calls = 0
for key in sorted(bodies):
    all_body_calls += len(bodies[key]["all_calls"])
for wa in sorted(WRITER_GLOBAL):
    tr = writer_trace[wa]
    wrow = tr.get("row")
    if not tr.get("found") or wrow is None:
        plain_store = False
        continue
    g = WRITER_GLOBAL[wa]
    pat = addr_token_re(g)
    if wrow["mnem"] != "mov":
        plain_store = False
    if not pat.search(wrow["ops"]):
        plain_store = False
    if tr["src"] == "UNKNOWN":
        plain_store = False
    lw = last_source_write.get(wa)
    if lw is not None and (lw["mnem"].startswith("call") or lw["mnem"] in IMPLICIT_EAX_MNEM):
        plain_store = False
if all_body_calls > 0:
    plain_store = False

shared_source = False
if len(writer_trace) == 2 and all(t.get("found") for t in writer_trace.values()):
    s1 = writer_trace[0x7cf778].get("src")
    s2 = writer_trace[0x7cf6ca].get("src")
    l1 = last_source_write.get(0x7cf778)
    l2 = last_source_write.get(0x7cf6ca)
    if s1 != "UNKNOWN" and s1 == s2 and l1 is not None and l2 is not None and l1["addr"] == l2["addr"]:
        shared_source = True

if named_calls or shared_source:
    verdict = "H1"
elif plain_store:
    verdict = "H2"
elif all_body_calls > 0:
    verdict = "H3"
else:
    verdict = "H3"

# ---------------- output ----------------
emit("R334-B Q2 GLOBAL WRITER PROVENANCE STATIC VERIFICATION")
emit("REQUESTED_HARNESS_TURNS: %d" % REQUESTED_TURNS)
emit("ACTUAL_HARNESS_TURNS: %s" % HARNESS_TURNS)
emit("OVERTIME: %s" % OVERTIME)
emit("")
emit("HASHES_AND_COUNTS")
emit("CORPUS_PATH: %s" % TSV)
emit("CORPUS_SHA256: %s" % sha_tsv.hexdigest())
emit("CORPUS_PHYSICAL_ROWS: %d" % physical_rows)
emit("CORPUS_PARSE_FAILURES: %d" % parse_failures)
emit("PE_PATH: %s" % PE_PATH)
emit("PE_SHA256: %s" % sha_pe)
emit("PE_IMAGE_BASE: %s (expected 0x00400000)" % hx(pe.OPTIONAL_HEADER.ImageBase))
emit("SYMBOLS_PATH: %s" % SYM_PATH)
emit("SYMBOLS_LINES: %d" % len(sym_lines))
emit("")

emit("1_STRICT_RET_BOUNDED_OWNING_BODIES")
if not bodies:
    emit("NO_STRICT_BODIES_FOUND")
for key in sorted(bodies):
    b = bodies[key]
    emit("BODY_ID: %s" % b["id"])
    emit("BODY_WRITERS: %s" % ",".join(hx(x) for x in b["writers"]))
    emit("BODY_ENTRY: %s" % hx(b["entry"]))
    emit("BODY_LAST: %s" % hx(b["last"]))
    emit("BODY_ROW_COUNT: %d" % len(b["rows"]))
    emit("BODY_HAS_FIRST_RET: %s" % ("YES" if b["has_ret"] else "NO"))
    emit("PREVIOUS_RET_BOUNDARY: %s" % (row_text(b["prev_ret"]) if b["prev_ret"] else "FILE_START"))
    emit("BODY_ROWS_BEGIN")
    for r in b["rows"]:
        emit(row_text(r))
    emit("BODY_ROWS_END")
    emit("")

emit("2_DECODED_CALLS_AND_CALL_SITES_INTO_BODIES")
for key in sorted(bodies):
    b = bodies[key]
    emit("BODY_ID: %s entry=%s last=%s" % (b["id"], hx(b["entry"]), hx(b["last"])))
    emit("DIRECT_CALL_TARGETS_IN_BODY_COUNT: %d" % len(b["direct_calls"]))
    if not b["direct_calls"]:
        emit("DIRECT_CALL_TARGETS_IN_BODY: NONE")
    for t, r in b["direct_calls"]:
        emit("DIRECT_CALL: target=%s row=%s" % (hx(t), row_text(r)))
    emit("ALL_CALL_MNEMONICS_IN_BODY_COUNT: %d" % len(b["all_calls"]))
    if not b["all_calls"]:
        emit("ALL_CALL_MNEMONICS_IN_BODY: NONE")
    for r in b["all_calls"]:
        emit("CALL_ROW: %s" % row_text(r))
    emit("CALL_SITES_INTO_BODY_COUNT: %d" % len(b["incoming_calls"]))
    if not b["incoming_calls"]:
        emit("CALL_SITES_INTO_BODY: NONE")
    for t, r in b["incoming_calls"]:
        pos = "ENTRY" if t == b["entry"] else "INTERIOR"
        emit("CALL_SITE: target=%s kind=%s row=%s" % (hx(t), pos, row_text(r)))
    emit("")

emit("3_BACKWARD_TRACES_IN_STRICT_BODY")
for wa in sorted(WRITER_GLOBAL):
    tr = writer_trace[wa]
    emit("WRITER: %s global=%s" % (hx(wa), hx(WRITER_GLOBAL[wa])))
    if not tr.get("found"):
        emit("STRICT_BODY: NOT_FOUND")
        emit("SOURCE_REGISTER: UNKNOWN")
        emit("LAST5_WRITES_TO_SOURCE: NONE")
        emit("LAST5_WRITES_TO_EAX: NONE")
        emit("LAST5_WRITES_TO_STACK_DERIVED_REG: NONE")
        emit("")
        continue
    emit("STRICT_BODY: %s" % tr["body"][0])
    emit("STORE_ROW: %s" % row_text(tr["row"]))
    emit("SOURCE_REGISTER: %s" % tr["src"])
    emit("LAST5_WRITES_TO_SOURCE register=%s chronological_ascending:" % tr["src"])
    if not tr["src_writes"]:
        emit("NONE")
    for r in tr["src_writes"]:
        emit("SOURCE_WRITE: %s" % row_text(r))
    emit("LAST5_WRITES_TO_EAX chronological_ascending:")
    if not tr["eax_writes"]:
        emit("NONE")
    for r in tr["eax_writes"]:
        emit("EAX_WRITE: %s" % row_text(r))
    emit("LAST5_WRITES_TO_STACK_DERIVED_REG chronological_ascending:")
    if not tr["stack_writes"]:
        emit("NONE")
    for r in tr["stack_writes"]:
        emit("STACK_DERIVED_WRITE: %s" % row_text(r))
    emit("")

emit("4_GLOBAL_REFERENCES_IN_STRICT_BODIES")
for key in sorted(bodies):
    b = bodies[key]
    emit("BODY_ID: %s" % b["id"])
    if not b["global_refs"]:
        emit("GLOBAL_REFS: NONE")
    for g, cls, r in b["global_refs"]:
        emit("GLOBAL_REF: global=%s class=%s row=%s" % (hx(g), cls, row_text(r)))
    emit("")

emit("5_PE_RAW32_ANCHORS")
emit("RAW32_NOTE: 8 raw file bytes; dwords shown little-endian")
for va in [0x87c584, 0xb78b9c, 0x7cf778, 0x7cf6ca]:
    a = anchors[va]
    emit("ANCHOR: va=%s rva=0x%08x raw32=%s dwords=%s section_status=%s" %
         (a["va"], a["rva"], a["raw"], a["dwords"], a["status"]))
for wa in sorted(WRITER_GLOBAL):
    key = writer_body.get(wa)
    if key is None:
        emit("BODY_ENTRY_ANCHOR: writer=%s NOT_FOUND" % hx(wa))
        continue
    ent = bodies[key]["entry"]
    a = body_entry_anchors[ent]
    emit("BODY_ENTRY_ANCHOR: writer=%s va=%s rva=0x%08x raw32=%s dwords=%s section_status=%s" %
         (hx(wa), a["va"], a["rva"], a["raw"], a["dwords"], a["status"]))
emit("FAKE_GLOBAL_PE_ANCEHOR_CHECK: va=%s rva=0x%08x raw32=%s section_status=%s" %
     (hx(FAKE_GLOBAL), fake_anchor["rva"], fake_anchor["raw"], fake_anchor["status"]))
emit("")

emit("6_SYMBOLS_EXACT_HITS")
required_sym_addrs = []
for wa in sorted(WRITER_GLOBAL):
    required_sym_addrs.append(wa)
    key = writer_body.get(wa)
    if key is not None:
        required_sym_addrs.append(bodies[key]["entry"])
for g in [0x87c584, 0xb78b9c]:
    required_sym_addrs.append(g)
for a in required_sym_addrs:
    hits = sym_hits(a)
    emit("SYMBOL_QUERY: %s hits=%d" % (hx(a), len(hits)))
    if not hits:
        emit("ZERO_HITS")
    for line_no, line in hits:
        emit("LINE %d: %s" % (line_no, line))
emit("SYMBOL_QUERIES_FOR_BODY_DIRECT_CALL_TARGETS")
if not call_target_symbols:
    emit("NO_DIRECT_CALL_TARGETS_IN_BODIES")
for t in sorted(call_target_symbols):
    hits = call_target_symbols[t]
    emit("SYMBOL_QUERY_CALL_TARGET: %s hits=%d" % (hx(t), len(hits)))
    if not hits:
        emit("ZERO_HITS")
    for line_no, line in hits:
        emit("LINE %d: %s" % (line_no, line))
emit("")

emit("7_CONTROLS")
pos_store = writer_rows[0x7cf778][0] if writer_rows[0x7cf778] else None
pos_store_ok = False
if pos_store is not None:
    pos_store_ok = (pos_store["mnem"] == "mov" and addr_token_re(0x87c584).search(pos_store["ops"]) is not None)
emit("POSITIVE_CONTROL_DECODED_STORE address=%s" % hx(0x7cf778))
emit("ROW: %s" % (row_text(pos_store) if pos_store else "NOT_FOUND"))
emit("RESULT: %s" % ("PASS" if pos_store_ok else "FAIL"))
pa = anchors[0x87c584]
pos_pe_ok = pa["raw"] != "UNAVAILABLE" and pa["status"].endswith("RAW_OK")
emit("POSITIVE_CONTROL_PE_ANCHOR va=%s raw32=%s section_status=%s RESULT: %s" %
     (hx(0x87c584), pa["raw"], pa["status"], "PASS" if pos_pe_ok else "FAIL"))
emit("NEGATIVE_CONTROL_FAKE_DECODED_ADDRESS %s operand_refs=%d rows_at_address=%d RESULT: %s" %
     (hx(FAKE_INSN), len(fake_ref_rows),
      sum(1 for r in fake_ref_rows if r["addr"] == FAKE_INSN),
      "PASS" if len(fake_ref_rows) == 0 else "FAIL"))
for r in fake_ref_rows[:5]:
    emit("FAKE_REF_ROW: %s" % row_text(r))
neg_pe_ok = fake_anchor["raw"] == "UNAVAILABLE" and fake_anchor["status"] == "NO_SECTION"
emit("NEGATIVE_CONTROL_FAKE_GLOBAL_PE %s raw32=%s section_status=%s RESULT: %s" %
     (hx(FAKE_GLOBAL), fake_anchor["raw"], fake_anchor["status"], "PASS" if neg_pe_ok else "FAIL"))
emit("")

emit("8_VERDICT")
emit("VERDICT: %s" % verdict)
emit("DECODED_CALL_ROWS_IN_STRICT_BODIES: %d" % all_body_calls)
emit("NAMED_ALLOCATOR_OR_CONFIG_CALL_TARGETS: %d" % len(named_calls))
emit("SHARED_SOURCE_SAME_REG_SAME_LAST_WRITE: %s" % ("YES" if shared_source else "NO"))
emit("PLAIN_STORE_TEST: %s" % ("PASS" if plain_store else "FAIL"))
emit("DECIDING_ROWS_BEGIN")
for wa in sorted(WRITER_GLOBAL):
    tr = writer_trace[wa]
    if tr.get("found"):
        emit("DECIDING_WRITER: %s" % row_text(tr["row"]))
        if tr["src_writes"]:
            emit("DECIDING_SOURCE_WRITE: %s" % row_text(tr["src_writes"][-1]))
        if tr["eax_writes"]:
            emit("DECIDING_EAX_WRITE: %s" % row_text(tr["eax_writes"][-1]))
for key in sorted(bodies):
    for t, r in bodies[key]["direct_calls"]:
        emit("DECIDING_BODY_DIRECT_CALL: target=%s row=%s" % (hx(t), row_text(r)))
    for r in bodies[key]["all_calls"]:
        if direct_target(r["ops"]) is None:
            emit("DECIDING_BODY_INDIRECT_CALL: %s" % row_text(r))
emit("DECIDING_ROWS_END")
emit("DECIDING_PE_BYTES_BEGIN")
for va in [0x87c584, 0xb78b9c, 0x7cf778, 0x7cf6ca]:
    a = anchors[va]
    emit("DECIDING_PE: va=%s raw32=%s dwords=%s section_status=%s" %
         (hx(va), a["raw"], a["dwords"], a["status"]))
for wa in sorted(WRITER_GLOBAL):
    key = writer_body.get(wa)
    if key is not None:
        a = body_entry_anchors[bodies[key]["entry"]]
        emit("DECIDING_PE_BODY_ENTRY: writer=%s va=%s raw32=%s section_status=%s" %
             (hx(wa), hx(a["va"]), a["raw"], a["status"]))
emit("DECIDING_PE_BYTES_END")
if verdict == "H2":
    emit("REASON: Both strict owner stores are mov register-to-global rows; strict bodies contain zero decoded call mnemonics; source-register traces show ordinary explicit register/memory writes and no decoded allocator, named API, configuration path, or shared same-write source.")
elif verdict == "H1":
    emit("REASON: A decoded direct call target has named allocator/configuration text in symbols.json, or both stores share the same source register and the same last source-write row inside the strict body.")
else:
    emit("REASON: Call mnemonics exist in a strict body but static text/symbols do not classify them as allocator, named API, configuration path, or shared source; insufficiency remains.")
emit("END_OF_RESULT")

with open(OUT_PATH, "w", encoding="ascii", errors="replace", newline="\n") as out:
    out.write("\n".join(clean(x) for x in L) + "\n")

print("WROTE", OUT_PATH)
print("CORPUS_SHA256", sha_tsv.hexdigest())
print("CORPUS_ROWS", physical_rows, "PARSE_FAILURES", parse_failures)
print("PE_SHA256", sha_pe)
print("BODIES", len(bodies), "CALLS_IN_BODIES", all_body_calls)
print("VERDICT", verdict)
print("OUTPUT_LINES", len(L))
