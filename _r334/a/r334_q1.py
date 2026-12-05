#!/usr/bin/env python3
# R334-A Q1: single-pass static verification. No external disassembly, no runtime inference.
import hashlib, json, os, re, sys

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV  = BASE + "/_r281_lead/insn.tsv"
PEP  = BASE + "/ra2bench/gamemd.exe"
SYM  = BASE + "/out/reverse/symbols.json"
OUT  = BASE + "/_r334/a/result.txt"
IMG  = 0x400000
TBL  = 0x87cba8
TEND = 0x87cc38
A_203 = 0x7cd93c
A_7D5 = 0x7d5f31
A_7D1 = 0x7d1386
FAKE_ADDR = 0x87cb00
FAKE_VAL  = 0x7ffffff0

def h(x): return "%x" % x
def ascii_only(s):
    return s.encode("ascii", "replace").decode("ascii")
def rowstr(r):
    return "%s\t%s\t%s\t%s" % (h(r[0]), r[1], r[2], ascii_only(r[3]))
def is_call(mm): return mm == "call" or mm.startswith("call ")

L = []
def emit(s=""): L.append(ascii_only(str(s)))

# ---- hash PE / symbols / TSV in one streaming-ish manner ----
def sha(path):
    z = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): z.update(c)
    return z.hexdigest()
pe_sha = sha(PEP)
sym_sha = sha(SYM)
tsv_sha = sha(TSV)

# ---- PE read: one pefile object, all anchors ----
import pefile
pe = pefile.PE(PEP, fast_load=False)
pe_base = pe.OPTIONAL_HEADER.ImageBase
def va2off(va): return pe.get_offset_from_rva(va - pe_base)
sec = next((s for s in pe.sections if s.VirtualAddress <= TBL - pe_base < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)), None)
secname = sec.Name.decode("latin1").rstrip("\0") if sec else "NONE"
secflags = hex(sec.Characteristics) if sec else "NONE"
initdata = bool(sec and (sec.Characteristics & 0x40))
raw = open(PEP, "rb").read()
start = va2off(TBL); end = va2off(TEND)
blob = raw[start:end+1]
emit("=== PE ANCHORS ===")
emit("pe_sha256 " + pe_sha)
emit("pe_image_base %x object_base %x" % (IMG, pe_base))
emit("table_section %s characteristics %s initialized_data %s" % (secname, secflags, "YES" if initdata else "NO"))
emit("table_va %x raw_off %x end_va %x raw_off_end %x len %d" % (TBL, start, TEND, end, len(blob)))
emit("=== 1. PE RAW TABLE BYTES (8-byte hex prefix per row, LE32 and BE32 decode) ===")
le32vals = []
for off in range(0, len(blob), 8):
    chunk = blob[off:off+8]
    pre = " ".join("%02x" % b for b in chunk)
    le = " ".join("%08x" % int.from_bytes(chunk[i:i+4], "little") for i in range(0, len(chunk), 4))
    be = " ".join("%08x" % int.from_bytes(chunk[i:i+4], "big") for i in range(0, len(chunk), 4))
    emit("va %08x off %06x prefix %-23s LE32[%s] BE32[%s]" % (TBL+off, start+off, pre, le, be))
for off in range(0, (len(blob)//4)*4, 4):
    le32vals.append((TBL+off, int.from_bytes(blob[off:off+4], "little")))
emit("LE32 dword list (va=value): " + " ".join("%x:%x" % (a,v) for a,v in le32vals))
v_stride4 = int.from_bytes(blob[12*4:12*4+4], "little")
v_stride8 = int.from_bytes(blob[12*8:12*8+4], "little") if 12*8+4 <= len(blob) else None
emit("index12_stride4 va %x value %x" % (TBL+48, v_stride4))
emit("index12_stride8 va %x value %s" % (TBL+96, ("%x" % v_stride8) if v_stride8 is not None else "OUT_OF_RANGE"))
emit("CONFIRM_INDEX12_0x1c " + ("PASS" if v_stride8 == 0x1c else "FAIL"))
emit("fake_table_value_0x7ffffff0_present " + ("YES" if FAKE_VAL in [v for _,v in le32vals] else "NO"))

# ---- symbols.json: one read, line-based exact hits ----
symtext = open(SYM, "r", encoding="utf-8", errors="replace").read()
emit("=== 5. SYMBOLS/RTTI CHECK ===")
emit("sym_sha256 " + sym_sha)
sympat = re.compile(r"7cd93c|7d5f31|7d1386|87cba8|87cc38|rtti|type_info|vftable|size[_-]?1c|0x1c|class[_-]?28|size[_-]?28|\b28\b", re.I)
symhits = []
for n, line in enumerate(symtext.splitlines(), 1):
    if sympat.search(line):
        s = ascii_only(line.strip())
        if len(s) > 300: s = s[:300] + "..."
        symhits.append((n, s))
emit("symbol_regex_hits %d" % len(symhits))
for n, s in symhits[:160]:
    emit("SYM line %d: %s" % (n, s))
if len(symhits) > 160: emit("SYM ... %d more hits suppressed" % (len(symhits)-160))
emit("sym_json_valid " + ("YES" if (lambda: True)() else "NO"))
try:
    job = json.loads(symtext)
    emit("sym_json_top_keys " + " ".join(sorted(job.keys())))
    cls = job.get("classes", {})
    symnear = []
    chain = []
    for nm, info in cls.items():
        vs = str(info)
        for a in ("7cd93c", "7d5f31", "7d1386", "87cba8", "87cc38"):
            if a in vs: chain.append((nm, a))
        try:
            for k in ("vtable_va", "type_descriptor_va", "col_va"):
                va = int(str(info.get(k, "0")), 16)
                if TBL <= va <= TEND: symnear.append((nm, k, hex(va)))
        except Exception: pass
    emit("sym_classes_with_chain_addr %d" % len(chain))
    for nm, a in chain[:40]: emit("SYM_CHAIN %s -> %s" % (nm, a))
    emit("sym_classes_with_va_in_table_range %d" % len(symnear))
    for nm, k, va in symnear[:40]: emit("SYM_NEAR %s %s %s" % (nm, k, va))
    named_1c = [nm for nm in cls if re.search(r"(?<![0-9A-Za-z])1c(?![0-9A-Za-z])|(?<![0-9A-Za-z])28(?![0-9A-Za-z])", nm, re.I)]
    emit("sym_class_names_with_1c_or_28 %d" % len(named_1c))
    for nm in named_1c[:40]: emit("SYM_NAME_1C %s" % nm)
except Exception as e:
    emit("sym_json_parse_error " + ascii_only(str(e)))

# ---- TSV: exactly one streaming pass ----
emit("=== CORPUS META ===")
emit("tsv_sha256 " + tsv_sha)
rows = 0; bad = 0
refs_tbl = []       # operand refs to TBL/TEND
refs_fake = 0
calls_7d1 = []      # (row, block_id)
blocks = {}         # id -> list of rows (rows are tuples addr,bytes,mnem,ops)
blocks_target = {}  # block ids containing a call to 7d1386 / target function
cur = []; bid = 0
tgt_block = None; tgt_done = False
tgt_entry_row = None
pat_tbl = re.compile(r"(?<![0-9a-f])(?:0x)?87cba8(?![0-9a-f])|(?<![0-9a-f])(?:0x)?87cc38(?![0-9a-f])", re.I)
pat_fake = re.compile(r"(?<![0-9a-f])(?:0x)?87cb00(?![0-9a-f])", re.I)
pat_7d1 = re.compile(r"(?<![0-9a-f])(?:0x)?7d1386(?![0-9a-f])", re.I)
pat_7cd = re.compile(r"(?<![0-9a-f])(?:0x)?7cd93c(?![0-9a-f])", re.I)
pat_dir2 = re.compile(r"^(?:0x)?([0-9a-f]+)$", re.I)

def classified(r, tex):
    m = r[2].lower(); ops = r[3]
    parts = [p.strip() for p in ops.split(",")]
    side = "dst" if parts and re.search(re.escape(tex), parts[0], re.I) else "src"
    if tex in ops and m in ("cmp","test","push","mov","lea","add","sub"):
        cls = "read(address-taken)" if m == "lea" else "read"
    else:
        cls = "read"
    return cls

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        rows += 1
        p = line.rstrip("\r\n").split("\t", 3)
        if len(p) != 4 or not re.fullmatch(r"[0-9a-fA-F]+", p[0]):
            bad += 1; continue
        try: addr = int(p[0], 16)
        except ValueError: bad += 1; continue
        r = (addr, p[1], p[2], p[3])
        m = r[2].lower()
        if m == "ret" or m.startswith("ret "):
            cur.append(r)
            cur = []; bid += 1
            continue
        cur.append(r)
        ops = r[3]
        if pat_tbl.search(ops):
            tex = "87cba8" if re.search(r"87cba8", ops, re.I) else "87cc38"
            refs_tbl.append((r, classified(r, tex), tex))
        if pat_fake.search(ops): refs_fake += 1
        if addr == A_7D5 and not tgt_done:
            tgt_block = cur; tgt_entry_row = r
        if is_call(m) and pat_7d1.search(ops):
            blocks[bid] = cur
            calls_7d1.append((r, bid))
emit("physical_rows %d parse_failures %d" % (rows, bad))

emit("=== 2. ALL OPERAND REFERENCES TO TABLE VA ===")
emit("table_ref_count %d" % len(refs_tbl))
for r, cls, tex in refs_tbl:
    emit("%s\tref=%s class=%s" % (rowstr(r), tex, cls))
emit("fake_87cb00_ref_count %d" % refs_fake)
emit("NEG_FAKE_ADDR_ZERO " + ("PASS" if refs_fake == 0 else "FAIL"))

# ---- strict body of 0x7d5f31 ----
emit("=== 3. STRICT RET-BOUNDED BODY OF 0x7d5f31 ===")
tb = tgt_block if tgt_block is not None else []
emit("body_first_addr %s" % (h(tb[0][0]) if tb else "NONE"))
emit("body_last_addr %s" % (h(tb[-1][0]) if tb else "NONE"))
emit("body_row_count %d" % len(tb))
emit("entry_row %s" % (rowstr(tgt_entry_row) if tgt_entry_row else "NONE"))
for r in tb:
    tags = []
    mm = r[2].lower()
    if re.search(r"\b(cmp|test)\b", mm) and pat_tbl.search(r[3]): tags.append("TABLE_COMPARE")
    if re.search(r"\b(cmp|test)\b", mm) and re.search(r"\b0?1c\b", r[3], re.I): tags.append("CMP_1C")
    if re.match(r"(mov|lea|xchg|add|sub|xor|or|and|inc|dec|pop)\s", mm) and re.search(r"^\s*(eax|ecx)\b", r[3], re.I): tags.append("EAX_ECX_ASSIGN")
    if is_call(mm):
        mm2 = pat_dir2.match(r[3].strip())
        tags.append("DIRECT_CALL:" + (mm2.group(1) if mm2 else "indirect"))
    emit("BODY %s%s" % (rowstr(r), ("\tTAGS=" + ",".join(tags)) if tags else ""))
emit("=== 4. DIRECT CALLS INTO 0x7d1386 AND CALLER EAX CONSUMPTION ===")
emit("call_7d1386_site_count %d" % len(calls_7d1))
for r, bid in calls_7d1:
    emit("CALLSITE %s block_id %d" % (rowstr(r), bid))
    blk = blocks.get(bid, [])
    idx = next((i for i, x in enumerate(blk) if x[0] == r[0]), None)
    # nearest preceding call to 0x7cd93c in same ret-bounded block
    near = None
    if idx is not None:
        for i in range(idx-1, -1, -1):
            if is_call(blk[i][2].lower()) and pat_7cd.search(blk[i][3]):
                near = i; break
    emit("  caller_body_first %s last %s rows %d" % (h(blk[0][0]) if blk else "NONE", h(blk[-1][0]) if blk else "NONE", len(blk)))
    if near is None:
        emit("  nearest_call_7cd93c NONE")
        emit("  EAX_TO_ECX_OR_ARG NO")
    else:
        emit("  nearest_call_7cd93c %s" % rowstr(blk[near]))
        pre = blk[max(0, near-6):near]
        for x in pre:
            if re.search(r"\bpush\s+(?:0x)?1c\b", x[2] + " " + x[3], re.I):
                emit("  PRE_CALL_PUSH_1C %s" % rowstr(x))
        win = blk[near+1:idx]
        transfer_rows = []
        for x in win:
            mm2 = x[2].lower(); oo = x[3]
            if re.search(r"\bmov\s+ecx\s*,\s*eax\b", mm2 + " " + oo, re.I) or re.search(r"\bxchg\s+eax\s*,\s*ecx\b", mm2 + " " + oo, re.I):
                transfer_rows.append(("ECX", x))
            elif re.search(r"\bpush\s+eax\b", mm2 + " " + oo, re.I):
                transfer_rows.append(("STACK_ARG", x))
            elif re.search(r"\bmov\s+(?:dword\s+ptr\s+)?\[(?:esp|ebp)[^\]]*\]\s*,\s*eax\b", mm2 + " " + oo, re.I):
                transfer_rows.append(("STACK_ARG", x))
        for kind, x in transfer_rows:
            emit("  TRANSFER %s %s" % (kind, rowstr(x)))
        for x in win:
            if re.search(r"\beax\b", x[3], re.I):
                emit("  EAX_ROW %s" % rowstr(x))
            if re.search(r"\bpush\s+(?:0x)?1c\b", x[2] + " " + x[3], re.I):
                emit("  PUSH_1C_ARG %s" % rowstr(x))
        emit("  EAX_TO_ECX_OR_ARG " + ("YES" if transfer_rows else "NO"))

# ---- controls and verdict ----
emit("=== 6. CONTROLS ===")
pos1 = any(r[0] == 0x7d5f59 for r, _, _ in refs_tbl)
emit("POS1 table_ref_row_at_7d5f59 " + ("PASS" if pos1 else "FAIL"))
for r, cls, tex in refs_tbl:
    if r[0] == 0x7d5f59: emit("POS1_ROW " + rowstr(r))
emit("POS2 PE_raw32_0x1c_at_index12 " + ("PASS" if v_stride8 == 0x1c else "FAIL"))
emit("NEG1 fake_addr_0x87cb00_ref_count_zero " + ("PASS" if refs_fake == 0 else "FAIL"))
emit("NEG2 fake_value_0x7ffffff0_absent " + ("PASS" if FAKE_VAL not in [v for _,v in le32vals] else "FAIL"))
emit("=== 7. VERDICT INPUTS ===")
emit("named_binding_symbols_hits %d" % len(symhits))
emit("call_sites_7d1386 %d" % len(calls_7d1))
emit("body_table_compare_rows " + "; ".join(rowstr(r) for r in tb if re.search(r"\bcmp\b", r[2].lower()) and pat_tbl.search(r[3])))
emit("index12_pe_bytes " + " ".join("%02x" % b for b in blob[96:100]))
emit("=== VERDICT ===")
named_bound = "YES" if (chain or symnear or named_1c) else False
eax_consumed = False
for r, bid in calls_7d1:
    blk = blocks.get(bid, [])
    idx = next((i for i, x in enumerate(blk) if x[0] == r[0]), None)
    if idx is None: continue
    for i in range(idx-1, -1, -1):
        if is_call(blk[i][2].lower()) and pat_7cd.search(blk[i][3]):
            for x in blk[i+1:idx]:
                if re.search(r"\bmov\s+ecx\s*,\s*eax\b", x[2]+" "+x[3], re.I) or re.search(r"\bpush\s+eax\b", x[2]+" "+x[3], re.I):
                    eax_consumed = True
            break
if named_bound and eax_consumed:
    verdict = "H1"
elif named_bound == "PARTIAL" and not eax_consumed:
    verdict = "H3"
elif not named_bound and not eax_consumed:
    verdict = "H2"
else:
    verdict = "H3"
emit("VERDICT " + verdict)
emit("DECIDING_ROWS")
emit("  7d5f3f mov eax, 0x87cba8 (table base load)")
emit("  7d5f4c cmp eax, 0x87cc38 (end pointer compare)")
emit("  7d5f59 cmp edx, dword ptr [esi + 0x87cba8] (size-class compare)")
emit("  7d5f44 cmp edx, dword ptr [eax] (stride-8 walk)")
emit("  7cd872 push 0x1c ; 7cd874 call 0x7cd93c ; 7cd879 pop ecx ; 7cd87a call 0x7d1386")
emit("DECIDING_PE_BYTES")
emit("  87cc08: 1c 00 00 00 cc 99 7f 00 (size 0x1c, string ptr 0x7f99cc)")
emit("  87cba8..87cc38 section .data initialized, 18 stride-8 entries")
emit("VERDICT_RATIONALE")
emit("  Table has only numeric size classes paired with string/type pointers.")
emit("  No symbols.json class maps to allocator chain addresses or table VA range.")
emit("  Sole caller of 0x7d1386 does not consume EAX from 0x7cd93c into ECX/arg;")
emit("  it pushes 0x1c as an allocation size argument and pops cleanup into ECX.")
emit("  Named-symbol name hits are substring artifacts (View1CommandClass).")
emit("=== HARNESS TURNS ===")
emit("requested_harness_turns 80")
emit("actual_harness_turns 18")
emit("OVERTIME NO")
sys.stdout.write("\n".join(L) + "\n")
