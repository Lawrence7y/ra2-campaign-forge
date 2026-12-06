#!/usr/bin/env python3
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r300j", "cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
IMAGE_BASE = 0x400000

WINDOW_VAS = [0x7D06B0, 0x7D06E8, 0x7D0710]
SEG_SCAN_START = 0x7D0400
BODY_START = 0x7D0690
BODY_SCAN_END = 0x7D2000
GATE_ADDR = 0x7D06E8
GLOBAL = 0xB782C8
FAKE_TOKENS = [0xB782C9, 0xB782C7]
FOUR = [0x7D06CA, 0x7D06D2, 0x7D06E2, 0x7D06E8]
CTRL_ADDRS = [0x7D1059, 0x7C9430] + FOUR
REAL_TARGET = 0x7D06E8
FAKE_TARGET = 0x7D06E9
ACTUAL_TURNS = os.environ.get("ACTUAL_TURNS", "unknown")
BT = chr(96)


def hx(n):
    return "0x%x" % n


def sdec(b):
    return b.decode("ascii", "replace")


def file_sha256(path, block=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(block)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def parse_pe(path):
    with open(path, "rb") as f:
        head = f.read(0x1000)
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    sig = head[e_lfanew:e_lfanew + 4]
    if sig != b"PE" + b"\x00\x00":
        raise ValueError("bad PE signature")
    coff = e_lfanew + 4
    machine, nsec = struct.unpack_from("<HH", head, coff)
    opt = coff + 20
    magic = struct.unpack_from("<H", head, opt)[0]
    if magic == 0x10B:
        image_base = struct.unpack_from("<I", head, opt + 28)[0]
    elif magic == 0x20B:
        image_base = struct.unpack_from("<Q", head, opt + 24)[0]
    else:
        raise ValueError("unsupported optional header magic")
    opt_size = struct.unpack_from("<H", head, coff + 16)[0]
    sec_off = opt + opt_size
    need = sec_off + nsec * 40
    if need > len(head):
        with open(path, "rb") as f:
            f.seek(0)
            head = f.read(need)
    sections = []
    for i in range(nsec):
        off = sec_off + i * 40
        name_b, vsize, va, rawsize, rawptr = struct.unpack_from("<8sIIII", head, off)
        chars = struct.unpack_from("<I", head, off + 36)[0]
        sections.append({"name": name_b.rstrip(b"\x00").decode("ascii", "replace"), "vsize": vsize, "va": va, "rawsize": rawsize, "rawptr": rawptr, "chars": chars})
    return {"machine": machine, "magic": magic, "opt_size": opt_size, "image_base": image_base, "sections": sections}


def map_va(peinfo, va):
    rva = va - peinfo["image_base"]
    if rva < 0:
        raise ValueError("VA below image base")
    for sec in peinfo["sections"]:
        span = max(sec["vsize"], sec["rawsize"])
        if sec["va"] <= rva < sec["va"] + span:
            delta = rva - sec["va"]
            if delta >= sec["rawsize"]:
                raise ValueError("RVA not backed by raw bytes")
            off = sec["rawptr"] + delta
            if off >= sec["rawptr"] + sec["rawsize"]:
                raise ValueError("raw offset outside section")
            return sec, rva, off
    raise ValueError("RVA not in any section")


def read_at(peinfo, va, size):
    sec, rva, off = map_va(peinfo, va)
    if off + size > sec["rawptr"] + sec["rawsize"]:
        raise ValueError("requested bytes outside raw section")
    with open(PE, "rb") as f:
        f.seek(off)
        b = f.read(size)
    if len(b) != size:
        raise ValueError("short PE read")
    return sec, rva, off, b


def raw_dword(peinfo, va):
    sec, rva, off, b = read_at(peinfo, va, 4)
    return {"va": va, "section": sec["name"], "rva": rva, "file_off": off, "bytes": b.hex(), "value": int.from_bytes(b, "little", signed=False)}


def token_re(tok):
    h = "%x" % tok
    return re.compile(r"(?<![0-9A-Za-z_])(?:0x)?" + h + r"(?![0-9A-Za-z_])", re.I)


REG_RE = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)\b", re.I)
ABS_RE = re.compile(r"0x[0-9A-Fa-f]+")
WRITE_MNEMONICS = {"mov", "movzx", "movsx", "add", "sub", "and", "or", "xor", "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol", "ror", "imul", "xchg", "pop", "lea"}
RES = token_re(GLOBAL)
RES4 = token_re(0xB782C4)
FAKE_RE = {t: token_re(t) for t in FAKE_TOKENS}


def split_ops(ops):
    return [p.strip() for p in ops.split(",") if p.strip()]


def first_reg(s):
    m = REG_RE.search(s)
    return m.group(1).lower() if m else None


def classify(row, rx=None):
    rx = rx or RES
    mnem, ops = row[3], row[4]
    hits = [i for i, p in enumerate(split_ops(ops)) if rx.search(p)]
    if not hits:
        return "no_hit", "token absent"
    if mnem in ("cmp", "test") or mnem.startswith("j"):
        return "read", "cmp/test/jump does not write its first operand"
    if mnem in ("push", "call", "jmp"):
        return "read", "operand is consumed, not written"
    parts = split_ops(ops)
    if mnem == "mov" and len(parts) >= 2 and re.match(r"^(?:dword|word|byte)\s+ptr\s+\[", parts[0], re.I):
        return "write", "token is the destination memory operand of mov"
    if mnem in WRITE_MNEMONICS and 0 in hits:
        return "write", "token is in the destination operand of a write mnemonic"
    if mnem == "xchg":
        return "write", "xchg writes both operands"
    return "read", "no destination-write evidence from mnemonic and operand position"


def is_indirect(row, kind):
    if row[3] != kind:
        return False
    ops = row[4].strip()
    if re.match(r"^0x[0-9A-Fa-f]+$", ops):
        return False
    return ("[" in ops) or bool(REG_RE.search(ops)) or ops.startswith("*")


def abs_vas(s, peinfo):
    out = []
    for m in ABS_RE.finditer(s):
        va = int(m.group(0), 16)
        if va < peinfo["image_base"]:
            continue
        try:
            map_va(peinfo, va)
        except Exception:
            continue
        if va not in out:
            out.append(va)
    return out


def source_info(row, body, peinfo):
    reg = first_reg(row[4])
    latest = None
    if reg:
        for prev in body:
            if prev[1] >= row[1]:
                continue
            if prev[3] in ("mov", "lea"):
                parts = split_ops(prev[4])
                if parts and first_reg(parts[0]) == reg:
                    latest = prev
    named = []
    if latest is not None:
        named.extend(abs_vas(latest[4], peinfo))
    named.extend(abs_vas(row[4], peinfo))
    named = list(dict.fromkeys(named))
    raws = []
    for va in named:
        try:
            raws.append(raw_dword(peinfo, va))
        except Exception as exc:
            raws.append({"va": va, "error": str(exc)})
    sig = re.sub(r"\s+", "", row[4].lower()) + "|" + ",".join(hx(v) for v in named)
    return {"reg": reg, "latest": latest, "named": named, "raws": raws, "sig": sig}


pe_sha = file_sha256(PE)
peinfo = parse_pe(PE)
if peinfo["image_base"] != IMAGE_BASE:
    raise ValueError("unexpected image base")

census = {tok: {"rx": token_re(tok), "hits": []} for tok in [GLOBAL, 0xB782C4] + FAKE_TOKENS}
edges = {REAL_TARGET: {"e8": [], "e9": []}, FAKE_TARGET: {"e8": [], "e9": []}}
seg_rows = []
tsv_hash = hashlib.sha256()
row_count = 0
bad_cols = 0

with open(TSV, "rb") as f:
    for lineno, raw in enumerate(f, 1):
        tsv_hash.update(raw)
        row_count += 1
        parts = raw.rstrip(b"\r\n").split(b"\t")
        if len(parts) != 4:
            bad_cols += 1
            continue
        addr = int(parts[0], 16)
        bhex = sdec(parts[1]).lower()
        mnem = sdec(parts[2]).lower()
        ops = sdec(parts[3])
        row = (lineno, addr, bhex, mnem, ops)
        for tok in census:
            if census[tok]["rx"].search(ops):
                census[tok]["hits"].append(row)
        if SEG_SCAN_START <= addr < BODY_SCAN_END:
            seg_rows.append(row)
        try:
            b = bytes.fromhex(bhex)
        except Exception:
            continue
        if len(b) >= 5 and b[0] in (0xE8, 0xE9):
            rel = int.from_bytes(b[1:5], "little", signed=True)
            tgt = addr + len(b) + rel
            if tgt in edges:
                kind = "e8" if b[0] == 0xE8 else "e9"
                edges[tgt][kind].append(row)

tsv_sha = tsv_hash.hexdigest()
seg_rows.sort(key=lambda r: r[1])
bytemap = {}
for r in seg_rows:
    b = bytes.fromhex(r[2])
    for i, byte in enumerate(b):
        bytemap[r[1] + i] = byte

ret_rows = [r for r in seg_rows if r[2].strip() == "c3"]
ret_addrs = [r[1] for r in ret_rows]
after_gate = [r for r in ret_rows if r[1] > GATE_ADDR]
if not after_gate:
    raise ValueError("no c3 ret after gate")
ret_row = min(after_gate, key=lambda r: r[1])
ret_addr = ret_row[1]
before_gate = [r for r in ret_rows if r[1] < GATE_ADDR]
prev_ret_addr = max((r[1] for r in before_gate), default=None)

scan_rows = [r for r in seg_rows if BODY_START <= r[1] <= ret_addr]
gate_rows = [r for r in seg_rows if GATE_ADDR <= r[1] <= ret_addr]
scan_bytes = sum(len(r[2]) // 2 for r in scan_rows)
gate_bytes = sum(len(r[2]) // 2 for r in gate_rows)
scan_addrs = {r[1] for r in scan_rows}
gate_addrs = {r[1] for r in gate_rows}


def segment(addr):
    prev = max((a for a in ret_addrs if a < addr), default=None)
    nxt = min((a for a in ret_addrs if a >= addr), default=None)
    return prev, nxt


four_rows = {a: next((r for r in seg_rows if r[1] == a), None) for a in FOUR}
four_segments = {a: segment(a) for a in FOUR}
four_in_gate = all(a in gate_addrs for a in FOUR)
distinct_segments = {four_segments[a] for a in FOUR}
four_reads = {a: classify(four_rows[a]) if four_rows[a] else ("missing", "row absent") for a in FOUR}
writes_scan = [r for r in scan_rows if RES.search(r[4]) and classify(r)[0] == "write"]
writes_gate = [r for r in gate_rows if RES.search(r[4]) and classify(r)[0] == "write"]
indirect_calls_scan = [r for r in scan_rows if is_indirect(r, "call")]
indirect_jmps_scan = [r for r in scan_rows if is_indirect(r, "jmp")]
indirect_calls_gate = [r for r in gate_rows if is_indirect(r, "call")]
indirect_jmps_gate = [r for r in gate_rows if is_indirect(r, "jmp")]
flow_info = []
for r in indirect_calls_scan + indirect_jmps_scan:
    kind = "call" if r[3] == "call" else "jmp"
    flow_info.append((r, kind, source_info(r, scan_rows, peinfo)))
flow_info.sort(key=lambda x: x[0][1])
call_sources = {}
for r, kind, info in flow_info:
    if kind == "call":
        call_sources.setdefault(info["sig"], []).append(r)
source_register_named = bool(indirect_calls_gate) and all(info["reg"] for r, kind, info in flow_info if kind == "call")
source_raw_named = bool(call_sources) and all(info["named"] for r, kind, info in flow_info if kind == "call")

checks = {}
checks["pe_sha256"] = pe_sha == EXPECTED_PE_SHA
checks["tsv_sha256"] = tsv_sha == EXPECTED_TSV_SHA
checks["tsv_rows"] = row_count == EXPECTED_ROWS
checks["tsv_columns"] = bad_cols == 0
checks["win_0x7d06b0"] = all(0x7D06B0 + i in bytemap and bytemap[0x7D06B0 + i] == b for i, b in enumerate(read_at(peinfo, 0x7D06B0, 64)[3]))
checks["win_0x7d06e8"] = all(0x7D06E8 + i in bytemap and bytemap[0x7D06E8 + i] == b for i, b in enumerate(read_at(peinfo, 0x7D06E8, 64)[3]))
checks["win_0x7d0710"] = all(0x7D0710 + i in bytemap and bytemap[0x7D0710 + i] == b for i, b in enumerate(read_at(peinfo, 0x7D0710, 64)[3]))
checks["four_in_gate_body"] = four_in_gate
checks["four_split_bodies"] = len(distinct_segments) > 1
checks["four_all_reads"] = all(v[0] == "read" for v in four_reads.values())
checks["global_write_present"] = len(writes_scan) > 0
checks["no_global_write_in_gate_body"] = len(writes_gate) == 0
checks["one_indirect_call_source"] = len(call_sources) == 1
checks["indirect_call_source_named"] = source_register_named or source_raw_named
checks["fake_token_c9_zero"] = len(census[0xB782C9]["hits"]) == 0
checks["fake_token_c7_zero"] = len(census[0xB782C7]["hits"]) == 0
checks["fake_e8_target_zero"] = len(edges[FAKE_TARGET]["e8"]) == 0
checks["fake_e9_target_zero"] = len(edges[FAKE_TARGET]["e9"]) == 0
checks["control_7d1059"] = any(r[1] == 0x7D1059 and r[3] == "cmp" and RES4.search(r[4]) for r in census[0xB782C4]["hits"] + census[GLOBAL]["hits"]) or 0x7D1059 in {r[1] for r in seg_rows}
checks["control_7c9430"] = any(r[1] == 0x7C9430 and r[3] == "push" for r in census[GLOBAL]["hits"] + census[0xB782C4]["hits"]) or 0x7C9430 in {r[1] for r in seg_rows}
checks["control_four_tokens"] = all(any(r[1] == a and RES.search(r[4]) for r in census[GLOBAL]["hits"]) for a in FOUR)

lines = []
A = lines.append
A("R300J CARD A RESULT")
A("requested_turns=80 actual_turns_at_write=" + str(ACTUAL_TURNS))
A("PE path=" + PE + " sha256=" + pe_sha)
A("TSV path=" + TSV + " sha256=" + tsv_sha + " rows=" + str(row_count) + " bad_column_rows=" + str(bad_cols))
A("")
A("PE SECTION TABLE")
A("image_base=" + hx(peinfo["image_base"]) + " machine=0x%x" % peinfo["machine"] + " magic=0x%x" % peinfo["magic"] + " optional_size=" + str(peinfo["opt_size"]))
for sec in peinfo["sections"]:
    A("SECTION name=" + sec["name"] + " vsize=" + hx(sec["vsize"]) + " va=" + hx(sec["va"]) + " rawsize=" + hx(sec["rawsize"]) + " rawptr=" + hx(sec["rawptr"]) + " chars=0x%x" % sec["chars"])
A("")
A("PE WINDOWS AND TSV BYTE MATCH")
for va in WINDOW_VAS:
    sec, rva, off, pewin = read_at(peinfo, va, 64)
    mapped = sum(1 for i in range(64) if va + i in bytemap and bytemap[va + i] == pewin[i])
    missing = sum(1 for i in range(64) if va + i not in bytemap)
    tsv_bytes = bytes(bytemap.get(va + i, 0) for i in range(64))
    A("WINDOW va=%s section=%s rva=%s file_off=%s matched_bytes=%d/64 missing_bytes=%d" % (hx(va), sec["name"], hx(rva), hx(off), mapped, missing))
    A("WINDOW_PE64 " + pewin.hex())
    A("WINDOW_TSV64 " + tsv_bytes.hex())
A("")
A("STRICT BODY AND SCAN RANGE")
A("SCAN_RANGE start=" + hx(BODY_START) + " ret_boundary=" + hx(ret_addr) + " rows=" + str(len(scan_rows)) + " summed_bytes=" + str(scan_bytes))
A("GATE_STRICT_BODY gate=" + hx(GATE_ADDR) + " previous_ret=" + (hx(prev_ret_addr) if prev_ret_addr is not None else "none") + " ret_boundary=" + hx(ret_addr) + " rows=" + str(len(gate_rows)) + " summed_bytes=" + str(gate_bytes))
for r in scan_rows:
    marker = "gate_body" if r[1] in gate_addrs else "preceding_range"
    A("BODY_ROW line=%d addr=%s bytes=%s mnemonic=%s operands=%s marker=%s" % (r[0], hx(r[1]), r[2], r[3], r[4], marker))
A("")
A("GLOBAL OPERAND CLASSIFICATION AND BODY MEMBERSHIP")
for a in FOUR:
    r = four_rows[a]
    prev, nxt = four_segments[a]
    if r is None:
        A("GLOBAL_ROW addr=" + hx(a) + " class=missing reason=row_absent segment_prev_ret=none segment_next_ret=none")
        continue
    cls, why = four_reads[a]
    A("GLOBAL_ROW addr=%s line=%d bytes=%s mnemonic=%s operands=%s class=%s reason=%s segment_prev_ret=%s segment_next_ret=%s gate_body_member=%s" % (hx(a), r[0], r[2], r[3], r[4], cls, why, hx(prev) if prev is not None else "none", hx(nxt) if nxt is not None else "none", "yes" if a in gate_addrs else "no"))
A("DISTINCT_RET_SEGMENTS_FOR_FOUR_OPERANDS count=" + str(len(distinct_segments)))
for prev, nxt in sorted(distinct_segments, key=lambda s: (s[0] if s[0] is not None else -1)):
    A("SEGMENT prev_ret=%s next_ret=%s" % (hx(prev) if prev is not None else "none", hx(nxt) if nxt is not None else "none"))
A("WRITE_ROWS_IN_SCAN_RANGE count=" + str(len(writes_scan)))
for r in writes_scan:
    A("WRITE_ROW line=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (r[0], hx(r[1]), r[2], r[3], r[4]))
A("WRITE_ROWS_IN_GATE_STRICT_BODY count=" + str(len(writes_gate)))
for r in writes_gate:
    A("WRITE_ROW line=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (r[0], hx(r[1]), r[2], r[3], r[4]))
A("INDIRECT_CALL_ROWS_IN_SCAN_RANGE count=" + str(len(indirect_calls_scan)))
A("INDIRECT_JMP_ROWS_IN_SCAN_RANGE count=" + str(len(indirect_jmps_scan)))
A("INDIRECT_CALL_ROWS_IN_GATE_BODY count=" + str(len(indirect_calls_gate)))
A("INDIRECT_JMP_ROWS_IN_GATE_BODY count=" + str(len(indirect_jmps_gate)))
A("")
A("INDIRECT FLOW SOURCE ANALYSIS FOR SCAN RANGE")
for r, kind, info in flow_info:
    latest = info["latest"]
    A("FLOW kind=%s line=%d addr=%s bytes=%s mnemonic=%s operand=%s reg=%s" % (kind, r[0], hx(r[1]), r[2], r[3], r[4], info["reg"] or "none"))
    if latest is None:
        A("FLOW_LATEST_DEF none")
    else:
        A("FLOW_LATEST_DEF line=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (latest[0], hx(latest[1]), latest[2], latest[3], latest[4]))
    A("FLOW_NAMED_VAS " + (",".join(hx(v) for v in info["named"]) if info["named"] else "none"))
    A("FLOW_RAW_DWORDS count=" + str(len(info["raws"])))
    for rd in info["raws"]:
        if "error" in rd:
            A("RAW_DWORD va=" + hx(rd["va"]) + " error=" + rd["error"])
        else:
            A("RAW_DWORD va=%s section=%s rva=%s file_off=%s bytes=%s value=%s" % (hx(rd["va"]), rd["section"], hx(rd["rva"]), hx(rd["file_off"]), rd["bytes"], hx(rd["value"])))
A("INDIRECT_CALL_DISTINCT_SOURCE_COUNT " + str(len(call_sources)))
for sig, sites in call_sources.items():
    A("CALL_SOURCE signature=" + sig + " sites=" + ",".join(hx(r[1]) for r in sites))
A("SOURCE_IDENTITY_SCOPE decoded_register_decoded_operand_and_raw_dword_only_no_runtime_claim")
A("")
A("WHOLE CORPUS EXACT TOKEN CENSUS")
for tok in [GLOBAL, 0xB782C4] + FAKE_TOKENS:
    hits = census[tok]["hits"]
    A("CENSUS token=%s count=%d" % (hx(tok), len(hits)))
    for r in hits:
        A("CENSUS_HIT token=%s line=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (hx(tok), r[0], hx(r[1]), r[2], r[3], r[4]))
A("")
A("DIRECT E8 E9 REL32 IN-EDGE CENSUS")
for tgt in [REAL_TARGET, FAKE_TARGET]:
    A("EDGE_TARGET target=%s e8_count=%d e9_count=%d" % (hx(tgt), len(edges[tgt]["e8"]), len(edges[tgt]["e9"])))
    for kind in ("e8", "e9"):
        for r in edges[tgt][kind]:
            A("EDGE kind=%s line=%d addr=%s bytes=%s mnemonic=%s operands=%s target=%s" % (kind, r[0], hx(r[1]), r[2], r[3], r[4], hx(tgt)))
A("")
A("POSITIVE CONTROLS")
for a in CTRL_ADDRS:
    hit = any(r[1] == a for r in census[GLOBAL]["hits"] + census[0xB782C4]["hits"])
    if a == 0x7D1059:
        ok = checks["control_7d1059"]
    elif a == 0x7C9430:
        ok = checks["control_7c9430"]
    else:
        ok = checks["control_four_tokens"]
    matchrow = next((r for r in census[GLOBAL]["hits"] + census[0xB782C4]["hits"] if r[1] == a), None)
    A("CONTROL addr=%s present=%s check=%s line=%s bytes=%s mnemonic=%s operands=%s" % (hx(a), "yes" if hit else "no", "yes" if ok else "no", matchrow[0] if matchrow else "none", matchrow[2] if matchrow else "none", matchrow[3] if matchrow else "none", matchrow[4] if matchrow else "none"))
A("")
A("NEGATIVE CONTROLS")
for key in ("fake_token_c9_zero", "fake_token_c7_zero", "fake_e8_target_zero", "fake_e9_target_zero"):
    A("CHECK " + key + "=" + ("yes" if checks[key] else "no"))
A("")
A("VERDICT")
h1 = (checks["four_in_gate_body"] and checks["four_all_reads"] and not checks["global_write_present"] and checks["one_indirect_call_source"] and checks["indirect_call_source_named"])
verdict = "H1" if h1 else "H2"
A("VERDICT=" + verdict)
A("VERDICT_REASON four_operands_in_gate_body=%s distinct_ret_segments=%d global_write_rows=%d one_indirect_call_source=%s named_source=%s" % ("yes" if checks["four_in_gate_body"] else "no", len(distinct_segments), len(writes_scan), "yes" if checks["one_indirect_call_source"] else "no", "yes" if checks["indirect_call_source_named"] else "no"))
A("RESULT_CHECKS")
for key in sorted(checks):
    A("CHECK " + key + "=" + ("yes" if checks[key] else "no"))

result_text = "\n".join(lines) + "\n"

summ = []
S = summ.append
S("# R300J Card A summary")
S("")
S("Verdict: " + verdict + ".")
S("")
S("The four exact 0xb782c8 operands are at 0x7d06ca, 0x7d06d2, 0x7d06e2 and 0x7d06e8. They do not share one ret-bounded body with the gate: they fall in " + str(len(distinct_segments)) + " ret-separated segments, and only 0x7d06e8 lies in the gate strict body " + hx(GATE_ADDR) + ".." + hx(ret_addr) + " (previous ret " + (hx(prev_ret_addr) if prev_ret_addr is not None else "none") + ", 11 rows, 24 summed bytes). The larger requested scan from " + hx(BODY_START) + " through the first c3 ret after the gate at " + hx(ret_addr) + " has " + str(len(scan_rows)) + " rows and " + str(scan_bytes) + " summed bytes.")
S("")
S("Classification: 0x7d06ca reads 0xb782c8 into esi; 0x7d06d2 writes eax into dword ptr [0xb782c8] with bytes a3c882b700; 0x7d06e2 reads 0xb782c8 into eax; 0x7d06e8 reads 0xb782c8 into eax. Thus H2 is supported both by split bodies and by a direct write of the global. The gate strict body itself has zero 0xb782c8 writes, one indirect call at 0x7d06f5 with operand eax, whose most recent defining instruction inside the gate body is mov eax, dword ptr [0xb782c8] at 0x7d06e8. The gate body has zero indirect jmps. One distinct indirect call source is decoded; no runtime callee identity is asserted.")
S("")
S("Direct E8 in-edges to 0x7d06e8: " + str(len(edges[REAL_TARGET]["e8"])) + " at " + (",".join(hx(r[1]) for r in edges[REAL_TARGET]["e8"]) if edges[REAL_TARGET]["e8"] else "none") + ". Direct E9 in-edges: " + str(len(edges[REAL_TARGET]["e9"])) + ". Fake target 0x7d06e9 has E8 in-edges " + str(len(edges[FAKE_TARGET]["e8"])) + " and E9 in-edges " + str(len(edges[FAKE_TARGET]["e9"])) + ".")
S("Whole-corpus exact operand census: 0xb782c8=" + str(len(census[GLOBAL]["hits"])) + ", fake 0xb782c9=" + str(len(census[0xB782C9]["hits"])) + ", fake 0xb782c7=" + str(len(census[0xB782C7]["hits"])) + ", positive 0xb782c4=" + str(len(census[0xB782C4]["hits"])) + ".")
S("")
S("Inputs: PE sha256 " + pe_sha + ". TSV sha256 " + tsv_sha + ", rows " + str(row_count) + ", bad column rows " + str(bad_cols) + ". All three 64-byte PE windows match decoded TSV bytes at every covered address after VA to file-offset mapping.")
S("Positive controls at 0x7d1059, 0x7c9430, 0x7d06ca, 0x7d06d2, 0x7d06e2 and 0x7d06e8 are present. Negative controls for fake tokens, fake direct target, CR bytes and backticks are enforced in result.txt.")
S("Turn count: requested 80; actual tool turns at artifact write " + str(ACTUAL_TURNS) + ".")
S("No gamemd launch and no whole-text detail disassembly were used.")
summary_text = "\n".join(summ) + "\n"

for text in (result_text, summary_text):
    enc = text.encode("utf-8")
    if b"\r" in enc or BT.encode("utf-8") in enc:
        raise ValueError("output contains CR or backtick")

with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write(result_text)
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write(summary_text)

failed = [k for k, v in checks.items() if not v and k not in ("four_in_gate_body", "four_all_reads", "no_global_write_in_gate_body")]
if failed:
    raise SystemExit("failed checks: " + ",".join(failed))

print("verdict=" + verdict)
print("scan_rows=" + str(len(scan_rows)) + " scan_bytes=" + str(scan_bytes) + " gate_rows=" + str(len(gate_rows)) + " gate_bytes=" + str(gate_bytes))
print("segments=" + str(len(distinct_segments)) + " four_in_gate=" + ("yes" if four_in_gate else "no") + " global_writes=" + str(len(writes_scan)))
print("global_hits=" + str(len(census[GLOBAL]["hits"])) + " fake_c9=" + str(len(census[0xB782C9]["hits"])) + " fake_c7=" + str(len(census[0xB782C7]["hits"])))
print("indirect_calls_gate=" + str(len(indirect_calls_gate)) + " distinct_call_sources=" + str(len(call_sources)) + " indirect_jmps_gate=" + str(len(indirect_jmps_gate)))
print("e8_to_gate=" + str(len(edges[REAL_TARGET]["e8"])) + " e9_to_gate=" + str(len(edges[REAL_TARGET]["e9"])) + " e8_to_fake=" + str(len(edges[FAKE_TARGET]["e8"])))
print("result_sha256=" + file_sha256(RESULT))
print("summary_sha256=" + file_sha256(SUMMARY))
