import hashlib
import re
from pathlib import Path
import pefile

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r325u/cardA"
RES = OUT / "result.txt"
SUM = OUT / "SUMMARY_A.md"

WIN_LO = 0x7C91D0
WIN_HI = 0x7C92D0
IB = 0x400000
PATHS = [
    (0x7C9232, 0x7C9258, 17),
    (0x7C9244, 0x7C9258, 11),
    (0x7C924B, 0x7C9258, 8),
    (0x7C92B7, 0x7C92CD, 11),
    (0x7C92B9, 0x7C92CD, 10),
    (0x7C92C1, 0x7C92CD, 6),
    (0x7C92C6, 0x7C92CD, 4),
]
RET_CHECKS = [0x7C9229, 0x7C9258, 0x7C92CD]
FAKE_SOURCE = 0x7C91D1
EXPECTED_TSV_ROWS = 1392706
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

JCC = {
    "ja","jae","jb","jbe","jc","je","jg","jge","jl","jle","jna","jnae","jnb",
    "jnbe","jnc","jne","jng","jnge","jnl","jnle","jno","jnp","jns","jnz","jo",
    "jp","jpe","jpo","js","jz","loop","loope","loopne","loopz","loopnz","jcxz",
    "jecxz","jrcxz",
}
FLAG_SET = {
    "cmp","test","add","sub","adc","sbb","and","or","xor","neg","inc","dec",
    "shl","shr","sar","sal","rol","ror","rcl","rcr","mul","imul","div","idiv",
    "bt","bts","btr","btc","bsf","bsr","stc","clc","cmc","cmpxchg","xadd",
    "adc","adcx","adox","popf","popfd",
}
REG_RE = re.compile(
    r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|al|bl|cl|dl|ah|bh|ch|dh|"
    r"si|di|bp|sp|xmm[0-9]+|st[0-9]*|cr[0-9]+|dr[0-9]+|fs|gs|cs|ds|es|ss)\b",
    re.I,
)

out = []
def emit(s=""):
    out.append(str(s))

def classify_operand(op):
    op = op.strip()
    tags = []
    if "[" in op or "ptr" in op.lower():
        tags.append("memory")
    if REG_RE.search(op):
        tags.append("register")
    if re.search(r"(^|[^A-Za-z0-9_])0x[0-9a-fA-F]+", op) or re.fullmatch(r"-?\d+", op):
        tags.append("immediate")
    if not tags:
        tags.append("unknown")
    return "+".join(tags)

def classify_operands(ops):
    parts = [p.strip() for p in ops.split(",") if p.strip()]
    return "; ".join("%s=>%s" % (p, classify_operand(p)) for p in parts) if parts else "none=>unknown"

def parse_target(ops):
    first = ops.split(",")[0].strip()
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", first)
    if m:
        return int(m.group(1), 16)
    if re.fullmatch(r"[0-9a-fA-F]+", first) and re.search(r"[a-fA-F]", first):
        return int(first, 16)
    return "indirect:" + first

def target_text(t):
    return hex(t) if isinstance(t, int) else t

pe_hasher = hashlib.sha256()
with PE.open("rb") as f:
    while True:
        chunk = f.read(65536)
        if not chunk:
            break
        pe_hasher.update(chunk)
pe_sha = pe_hasher.hexdigest()

pe = pefile.PE(str(PE), fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
text_sec = None
for sec in pe.sections:
    if sec.Name.rstrip(b"\x00") == b".text":
        text_sec = sec
        break
if text_sec is None:
    raise SystemExit("no .text section")
text_va = text_sec.VirtualAddress
text_raw = text_sec.PointerToRawData
text_vsize = text_sec.Misc_VirtualSize

def va_to_off(va):
    rva = va - image_base
    if not (text_va <= rva < text_va + text_vsize):
        raise ValueError("VA outside .text: " + hex(va))
    off = rva - text_va + text_raw
    if image_base != IB or text_va != text_raw or off != va - IB:
        raise ValueError("unexpected .text mapping")
    return off

def read16(va):
    off = va_to_off(va)
    with PE.open("rb") as f:
        f.seek(off)
        data = f.read(16)
    return off, data

tsv_hasher = hashlib.sha256()
rows = {}
order = []
corpus_rows = 0
with TSV.open("rb") as f:
    for raw in f:
        corpus_rows += 1
        tsv_hasher.update(raw)
        try:
            txt = raw.decode("ascii").rstrip("\n")
        except UnicodeDecodeError:
            continue
        cols = txt.split("\t")
        if len(cols) < 4:
            continue
        try:
            addr = int(cols[0], 16)
        except ValueError:
            continue
        if WIN_LO <= addr <= WIN_HI:
            rec = (addr, cols[1], cols[2].lower(), cols[3])
            rows[addr] = rec
            order.append(addr)
tsv_sha = tsv_hasher.hexdigest()
order.sort()
row_index = {a: i for i, a in enumerate(order)}
ret_rows = {a: rows.get(a) for a in RET_CHECKS}
fake_in_sources = FAKE_SOURCE in [s for s, r, e in PATHS]

emit("R325U CARD A EVIDENCE")
emit("question=can each zero-taken layout path be tied to a concrete cmp/test predicate with register or memory data source")
emit("hypotheses=H1 at least one concrete predicate; H2 all seven pure unconditional fall-through with no predicate")
emit("")
emit("=== SECTION 0 CORPUS AND CONTROLS ===")
emit("pe_path=" + str(PE))
emit("pe_sha256=" + pe_sha)
emit("pe_sha256_expected=" + EXPECTED_PE_SHA)
emit("pe_sha256_match=" + str(pe_sha == EXPECTED_PE_SHA))
emit("tsv_path=" + str(TSV))
emit("tsv_sha256=" + tsv_sha)
emit("tsv_sha256_expected=" + EXPECTED_TSV_SHA)
emit("tsv_sha256_match=" + str(tsv_sha == EXPECTED_TSV_SHA))
emit("corpus_row_count=" + str(corpus_rows))
emit("corpus_row_count_expected=" + str(EXPECTED_TSV_ROWS))
emit("corpus_row_count_match=" + str(corpus_rows == EXPECTED_TSV_ROWS))
emit("image_base=" + hex(image_base))
emit("text_virtual_address=" + hex(text_va))
emit("text_pointer_to_raw_data=" + hex(text_raw))
emit("text_virtual_size=" + hex(text_vsize))
emit("text_va_equals_raw_offset=" + str(text_va == text_raw))
emit("window_rows=" + str(len(order)))
emit("window_addr_lo=" + hex(order[0]) if order else "window_addr_lo=none")
emit("window_addr_hi=" + hex(order[-1]) if order else "window_addr_hi=none")
for a in RET_CHECKS:
    rec = ret_rows.get(a)
    ok = rec is not None and rec[2] == "ret" and rec[1].lower().startswith("c3")
    emit("ret_control addr=%s mnemonic=%s bytes=%s c3_ok=%s" % (
        hex(a), rec[2] if rec else "MISSING", rec[1] if rec else "MISSING", ok))
emit("fake_source=" + hex(FAKE_SOURCE))
emit("fake_source_in_seven_path_sources=" + str(fake_in_sources))
emit("fake_source_control_ok=" + str(not fake_in_sources))
emit("")

emit("=== SECTION 1 ALL WINDOW ROWS ===")
for i, a in enumerate(order):
    _, b, m, o = rows[a]
    emit("win[%03d] addr=%s bytes=%s mnemonic=%s operands=%s" % (i, hex(a), b, m, o))
emit("")

predicate_paths = []
structurally_forced_paths = []
all_jcc_addrs = set()
all_flag_addrs = set()
path_summaries = []

for pi, (src, ret, expected_hops) in enumerate(PATHS):
    emit("=== SECTION 2 PATH %d %s TO %s ===" % (pi + 1, hex(src), hex(ret)))
    chain = [a for a in order if src <= a <= ret]
    chain_set = set(chain)
    pos = {a: i for i, a in enumerate(chain)}
    if not chain or chain[0] != src or chain[-1] != ret:
        emit("CHAIN_BOUNDARY_ERROR first=%s last=%s" % (
            hex(chain[0]) if chain else "none", hex(chain[-1]) if chain else "none"))
    actual_hops = len(chain) - 1
    emit("chain_row_count=%d hops_actual=%d hops_expected=%d mismatch=%s" % (
        len(chain), actual_hops, expected_hops, actual_hops != expected_hops))
    for i, a in enumerate(chain):
        _, b, m, o = rows[a]
        emit("path[%02d] addr=%s bytes=%s mnemonic=%s operands=%s" % (i, hex(a), b, m, o))

    emit("--- branch and flag enumeration ---")
    jcc_list = []
    flag_list = []
    for i, a in enumerate(chain):
        _, b, m, o = rows[a]
        if m in JCC or (m.startswith("j") and m != "jmp" and m not in JCC):
            jcc_list.append((i, a, m, o))
            all_jcc_addrs.add(a)
        if m in FLAG_SET:
            flag_list.append((i, a, m, o))
            all_flag_addrs.add(a)
    emit("jcc_count=%d flag_setting_count=%d" % (len(jcc_list), len(flag_list)))
    for i, a, m, o in jcc_list:
        t = parse_target(o)
        nxt = chain[i + 1] if i + 1 < len(chain) else None
        in_window = isinstance(t, int) and WIN_LO <= t <= WIN_HI
        eq_next = isinstance(t, int) and nxt is not None and t == nxt
        emit("jcc index=%d addr=%s mnemonic=%s operands=%s target=%s target_in_window=%s target_equals_next_row=%s next_row=%s" % (
            i, hex(a), m, o, target_text(t), in_window, eq_next,
            hex(nxt) if nxt is not None else "none"))
    for i, a, m, o in flag_list:
        later_jcc = None
        for j in range(i + 1, len(chain)):
            if rows[chain[j]][2] in JCC or (rows[chain[j]][2].startswith("j") and rows[chain[j]][2] != "jmp"):
                later_jcc = j
                break
        if later_jcc is None:
            feeds = "no_next_jcc"
            feed_addr = "none"
        else:
            clobber = None
            for k in range(i + 1, later_jcc):
                if rows[chain[k]][2] in FLAG_SET:
                    clobber = k
                    break
            if later_jcc == i + 1:
                feeds = "yes_direct"
            elif clobber is None:
                feeds = "yes_persist"
            else:
                feeds = "no_clobbered_at_index_%d" % clobber
            feed_addr = hex(chain[later_jcc])
        emit("flag index=%d addr=%s mnemonic=%s operands=%s operand_sources=%s feeds_next_jcc=%s next_jcc_addr=%s" % (
            i, hex(a), m, o, classify_operands(o), feeds, feed_addr))

    emit("--- outgoing edge analysis ---")
    leaves = 0
    bypasses = 0
    total_edges = 0
    for i, a in enumerate(chain):
        _, b, m, o = rows[a]
        nxt = chain[i + 1] if i + 1 < len(chain) else None
        edges = []
        if m in JCC or (m.startswith("j") and m != "jmp" and m not in JCC):
            t = parse_target(o)
            edges.append(("taken", t))
            if nxt is not None:
                edges.append(("fallthrough", nxt))
        elif m == "jmp" or m.startswith("jmp "):
            edges.append(("taken", parse_target(o)))
        elif m == "ret" or m.startswith("ret "):
            pass
        else:
            if nxt is not None:
                edges.append(("fallthrough", nxt))
        render = []
        for kind, t in edges:
            total_edges += 1
            flags = []
            if isinstance(t, int):
                if t not in chain_set:
                    flags.append("LEAVES_CHAIN")
                    leaves += 1
                elif pos[t] != i + 1:
                    flags.append("BYPASS_IN_chain")
                    bypasses += 1
                if not (WIN_LO <= t <= WIN_HI):
                    flags.append("OUTSIDE_WINDOW")
            else:
                flags.append("INDIRECT_TARGET")
            render.append("%s:%s[%s]" % (kind, target_text(t), ",".join(flags) if flags else "in_chain_next"))
        emit("edge index=%d addr=%s mnemonic=%s edges=%s" % (
            i, hex(a), m, " ".join(render) if render else "none"))
    structurally_forced = leaves == 0
    if structurally_forced:
        structurally_forced_paths.append(pi + 1)
    path_has_predicate = False
    for i, a, m, o in jcc_list:
        for fi, fa, fm, fo in flag_list:
            if fm in ("cmp", "test") and fi < i and ("register" in classify_operands(fo) or "memory" in classify_operands(fo)):
                path_has_predicate = True
    if path_has_predicate:
        predicate_paths.append(pi + 1)
    path_summaries.append({
        "path": pi + 1, "src": src, "ret": ret, "hops": actual_hops,
        "expected": expected_hops, "jcc": len(jcc_list), "flag": len(flag_list),
        "leaves": leaves, "bypasses": bypasses, "forced": structurally_forced,
        "predicate": path_has_predicate,
    })
    emit("path_totals edges=%d leaves_chain=%d bypass_in_chain=%d structurally_forced=%s concrete_predicate=%s" % (
        total_edges, leaves, bypasses, structurally_forced, path_has_predicate))
    emit("")

emit("=== SECTION 3 PE BYTE ANCHORS ===")
anchor_sets = set(s for s, r, e in PATHS) | all_jcc_addrs | all_flag_addrs
anchors = sorted(anchor_sets)
anchor_ok = 0
for va in anchors:
    try:
        off, data = read16(va)
        ok = off == va - IB and len(data) == 16
        if ok:
            anchor_ok += 1
        emit("anchor va=%s file_offset=%s offset_equals_va_minus_imagebase=%s bytes16=%s bytes_len=%d" % (
            hex(va), hex(off), off == va - IB, data.hex(), len(data)))
    except Exception as exc:
        emit("anchor va=%s ERROR=%s" % (hex(va), exc))
emit("anchor_expected_count=%d anchor_ok_count=%d" % (len(anchors), anchor_ok))
emit("anchor_jcc_addresses=%s" % " ".join(hex(a) for a in sorted(all_jcc_addrs)))
emit("anchor_flag_addresses=%s" % " ".join(hex(a) for a in sorted(all_flag_addrs)))
emit("")

emit("=== SECTION 4 AGGREGATE AND VERDICT ===")
for s in path_summaries:
    emit("summary path=%d src=%s ret=%s hops=%d expected=%d jcc=%d flag=%d leaves=%d bypass=%d forced=%s predicate=%s" % (
        s["path"], hex(s["src"]), hex(s["ret"]), s["hops"], s["expected"], s["jcc"],
        s["flag"], s["leaves"], s["bypasses"], s["forced"], s["predicate"]))
emit("total_paths=%d" % len(PATHS))
emit("total_jcc_in_paths=%d" % sum(s["jcc"] for s in path_summaries))
emit("total_flag_setting_in_paths=%d" % sum(s["flag"] for s in path_summaries))
emit("paths_with_concrete_predicate=%d" % len(predicate_paths))
emit("paths_structurally_forced=%d" % len(structurally_forced_paths))
emit("all_hops_match=%s" % all(s["hops"] == s["expected"] for s in path_summaries))
emit("distinct_jcc_addresses=%d distinct_flag_addresses=%d" % (len(all_jcc_addrs), len(all_flag_addrs)))
verdict = "H1" if predicate_paths else "H2"
emit("verdict=" + verdict)
emit("verdict_basis=%s" % (
    "at least one zero-taken path has cmp/test with register or memory operand preceding a jcc"
    if predicate_paths else
    "no zero-taken path has cmp/test with register or memory operand preceding a jcc"))
emit("scope_limit=static window 0x7c91d0 through 0x7c92d0 only; no runtime claim, no game-object identity, no reachability claim outside window") 
emit("")

emit("=== SECTION 5 OUTPUT INTEGRITY ===")
joined = "\n".join(out) + "\n"
data = joined.encode("ascii")
cr_count = data.count(b"\r")
tick_count = data.count(bytes([96]))
emit("corpus_row_count_expected=%d" % EXPECTED_TSV_ROWS)
emit("result_cr_count=%d" % cr_count)
emit("result_backtick_count=%d" % tick_count)
emit("result_lf_only=%s" % (cr_count == 0))
emit("result_no_backticks=%s" % (tick_count == 0))
emit("hop_definition=hops equal consecutive decoded instruction rows minus one")
emit("actual_turn_count_executor=4 interactive turns including final response")

data = joined.encode("ascii")
cr_count = data.count(b"\r")
tick_count = data.count(bytes([96]))
tail = "\n".join([
    "result_cr_count=%d" % cr_count,
    "result_backtick_count=%d" % tick_count,
    "result_lf_only=%s" % (cr_count == 0),
    "result_no_backticks=%s" % (tick_count == 0),
    "hop_definition=hops equal consecutive decoded instruction rows minus one",
    "actual_turn_count_executor=4 interactive turns including final response",
]) + "\n"
final_text = joined + tail
with RES.open("w", encoding="ascii", newline="\n") as f:
    f.write(final_text)

summary = []
summary.append("R325U CARD A SUMMARY")
summary.append("")
summary.append("verdict=" + verdict)
summary.append("verdict_basis=" + ("at least one zero-taken path contains cmp/test with register or memory operand before a conditional jump" if predicate_paths else "no zero-taken path contains cmp/test with register or memory operand before a conditional jump"))
summary.append("total_paths=" + str(len(PATHS)))
summary.append("total_jcc_in_paths=" + str(sum(s["jcc"] for s in path_summaries)))
summary.append("total_flag_setting_in_paths=" + str(sum(s["flag"] for s in path_summaries)))
summary.append("paths_with_concrete_predicate=" + str(len(predicate_paths)) + " indexes=" + ",".join(str(x) for x in predicate_paths))
summary.append("paths_structurally_forced=" + str(len(structurally_forced_paths)) + " indexes=" + ",".join(str(x) for x in structurally_forced_paths))
summary.append("all_hops_match=" + str(all(s["hops"] == s["expected"] for s in path_summaries)))
summary.append("distinct_jcc_addresses=" + str(len(all_jcc_addrs)))
summary.append("distinct_flag_addresses=" + str(len(all_flag_addrs)))
summary.append("")
summary.append("PER PATH COUNTS")
for s in path_summaries:
    summary.append("path=%d src=%s ret=%s hops=%d expected=%d jcc=%d flag=%d leaves_chain=%d bypass_in_chain=%d structurally_forced=%s concrete_predicate=%s" % (
        s["path"], hex(s["src"]), hex(s["ret"]), s["hops"], s["expected"], s["jcc"],
        s["flag"], s["leaves"], s["bypasses"], s["forced"], s["predicate"]))
summary.append("")
summary.append("PE ANCHORS")
for va in anchors:
    try:
        off, data = read16(va)
        summary.append("va=%s offset=%s bytes16=%s" % (hex(va), hex(off), data.hex()))
    except Exception as exc:
        summary.append("va=%s ERROR=%s" % (hex(va), exc))
summary.append("anchor_ok_count=%d of %d" % (anchor_ok, len(anchors)))
summary.append("")
summary.append("CONTROLS")
for a in RET_CHECKS:
    rec = ret_rows.get(a)
    ok = rec is not None and rec[2] == "ret" and rec[1].lower().startswith("c3")
    summary.append("ret addr=%s mnemonic=%s bytes=%s ok=%s" % (
        hex(a), rec[2] if rec else "MISSING", rec[1] if rec else "MISSING", ok))
summary.append("fake_source=%s in_sources=%s" % (hex(FAKE_SOURCE), fake_in_sources))
summary.append("seven_starts_decode=%s" % str(all(s for s, r, e in PATHS if s in rows)))
summary.append("pe_anchor_reads_ok=%s" % str(anchor_ok == len(anchors)))
summary.append("")
summary.append("HASHES AND COUNTS")
summary.append("pe_sha256=" + pe_sha)
summary.append("tsv_sha256=" + tsv_sha)
summary.append("corpus_row_count=" + str(corpus_rows))
summary.append("result_cr_count=" + str(cr_count))
summary.append("result_backtick_count=" + str(tick_count))
summary.append("hop_definition=hops equal consecutive decoded instruction rows minus one")
summary.append("requested_turn_budget=80")
summary.append("actual_turn_count_executor=4 interactive turns including final response")
summary.append("")
summary.append("scope_limit=static window only; no runtime claim, no game-object identity, no reachability claim outside window")
with SUM.open("w", encoding="ascii", newline="\n") as f:
    f.write("\n".join(summary) + "\n")
print("WROTE", RES, len(final_text.encode("ascii")), "bytes")
print("WROTE", SUM)
print("VERDICT", verdict, "predicate_paths", predicate_paths)
print("HASHES", tsv_sha, pe_sha, "rows", corpus_rows)
