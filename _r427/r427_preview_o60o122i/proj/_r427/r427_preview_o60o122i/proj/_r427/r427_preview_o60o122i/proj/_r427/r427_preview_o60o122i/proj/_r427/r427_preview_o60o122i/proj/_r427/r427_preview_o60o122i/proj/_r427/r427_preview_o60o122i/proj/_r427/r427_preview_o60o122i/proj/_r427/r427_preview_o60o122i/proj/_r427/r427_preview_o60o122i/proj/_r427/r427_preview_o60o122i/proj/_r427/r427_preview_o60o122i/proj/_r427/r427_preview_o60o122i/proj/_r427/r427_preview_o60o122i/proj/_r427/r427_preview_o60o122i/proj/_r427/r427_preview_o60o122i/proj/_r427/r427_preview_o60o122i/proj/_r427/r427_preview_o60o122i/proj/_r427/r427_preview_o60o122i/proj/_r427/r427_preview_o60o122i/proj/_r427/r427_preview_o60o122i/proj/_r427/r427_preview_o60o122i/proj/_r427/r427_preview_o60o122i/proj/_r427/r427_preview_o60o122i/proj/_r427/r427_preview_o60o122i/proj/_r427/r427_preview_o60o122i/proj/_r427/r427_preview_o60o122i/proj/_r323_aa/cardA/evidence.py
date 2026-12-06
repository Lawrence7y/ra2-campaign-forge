#!/usr/bin/env python3
import os
import re
import sys
import struct
import hashlib
from collections import Counter, defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r323_aa/cardA"
RESULT = OUTDIR + "/result.txt"
SUMMARY = OUTDIR + "/SUMMARY_A.md"
ESI_TMP = OUTDIR + "/.esi_rows.tmp"
NON_TMP = OUTDIR + "/.non_esi_rows.tmp"

EXPECTED_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
EXPECTED_IMAGE_BASE = 0x400000
PARENT_LO = 0x665647
PARENT_HI = 0x667a26
DISPS = (0x10, 0x14, 0x13e8, 0x13ec)
TARGETS = {0x66567c: 0x10, 0x66567f: 0x14, 0x66714a: 0x13e8, 0x667157: 0x13ec}
FAKES = (0x66567d, 0x665680, 0x66714b, 0x667158)

REG_TOKENS = {
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
    "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"
}
for _i in range(8, 16):
    REG_TOKENS.add("r" + str(_i))
    REG_TOKENS.add("r" + str(_i) + "d")
    REG_TOKENS.add("r" + str(_i) + "w")

PREFIX_WORDS = {"rep", "repe", "repz", "repne", "repnz", "lock", "data16", "addr32", "notrack", "bnd"}
NO_MEM = {"lea", "nop"}
READ_ALL = {"cmp", "test", "bt", "idiv", "div", "mul", "push", "call", "jmp", "ljmp", "lcall"}
WRITE_DEST = {"mov", "movabs", "movzx", "movsx", "movsxd", "pop"}
RMW_DEST = {
    "add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec", "neg", "not",
    "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr", "bts", "btr", "btc",
    "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "xchg", "adcx", "adox"
}
STRING_OPS = {
    "movs", "movsb", "movsw", "movsd", "movsq", "stos", "stosb", "stosw", "stosd", "stosq",
    "lods", "lodsb", "lodsw", "lodsd", "lodsq", "cmps", "cmpsb", "cmpsw", "cmpsd", "cmpsq",
    "scas", "scasb", "scasw", "scasd", "scasq", "ins", "insb", "insw", "insd",
    "outs", "outsb", "outsw", "outsd"
}


def clean(s):
    return s.replace("\r", "").replace(chr(96), "").replace("\n", " ")


def parse_addr(s):
    t = s.strip().lower()
    if t.startswith("0x"):
        return int(t, 16)
    if re.fullmatch(r"[0-9a-f]+", t):
        return int(t, 16)
    return int(t, 0)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def split_operands(opstr):
    out = []
    start = 0
    depth = 0
    for i, ch in enumerate(opstr):
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            out.append(opstr[start:i].strip())
            start = i + 1
    out.append(opstr[start:].strip())
    return out


def find_brackets(opstr):
    out = []
    i = 0
    while i < len(opstr):
        if opstr[i] == "[":
            j = opstr.find("]", i + 1)
            if j < 0:
                break
            out.append(opstr[i + 1:j])
            i = j + 1
        else:
            i += 1
    return out


def numeric_term(term):
    t = term.lower()
    if re.fullmatch(r"0x[0-9a-f]+", t):
        return int(t, 16)
    if re.fullmatch(r"[0-9a-f]+h", t):
        return int(t[:-1], 16)
    if re.fullmatch(r"[0-9]+", t):
        return int(t, 10)
    return None


def parse_bracket(expr):
    e = clean(expr).strip().lower().replace(" ", "")
    disp = 0
    unsaled = []
    scaled = []
    for sign, raw in re.findall(r"([+-]?)([^+-]+)", e):
        term = raw.strip()
        if not term:
            continue
        val = numeric_term(term)
        if val is not None:
            disp += -val if sign == "-" else val
            continue
        if "*" in term:
            for reg in REG_TOKENS:
                if re.search(r"(?<![a-z0-9])" + re.escape(reg) + r"(?![a-z0-9])", term):
                    scaled.append(reg)
            continue
        if term in REG_TOKENS:
            unsaled.append(term)
    if "esi" in unsaled:
        base = "esi"
    elif unsaled:
        base = "other:" + ",".join(unsaled)
    elif scaled:
        base = "scaled_only:" + ",".join(sorted(set(scaled)))
    else:
        base = "none"
    return {"disp": disp, "base": base, "unsaled": unsaled, "scaled": scaled}


def base_mnemonic(m):
    toks = clean(m).strip().lower().split()
    while toks and toks[0] in PREFIX_WORDS:
        toks.pop(0)
    return toks[0] if toks else ""


def classify(mnemonic, op_idx, op_count):
    b = base_mnemonic(mnemonic)
    if b in NO_MEM or b.startswith("prefetch"):
        return "none"
    if b in STRING_OPS:
        return "none"
    if b in READ_ALL:
        return "read"
    if b.startswith("set") and op_idx == 0:
        return "write"
    if b in WRITE_DEST:
        return "write" if op_idx == 0 else "read"
    if b == "imul":
        if op_count <= 1:
            return "read"
        return "write" if op_idx == 0 else "read"
    if b in RMW_DEST:
        if op_idx == 0:
            return "rmw"
        return "rmw" if b in {"xadd", "xchg", "cmpxchg", "cmpxchg8b", "cmpxchg16b"} else "read"
    if b.startswith("j"):
        return "read" if op_idx == 0 else "none"
    return "unknown"


def bucket(cls):
    if cls in ("write", "read"):
        return cls
    return "other"


def parse_bytes(s):
    return bytes(int(x, 16) for x in re.findall(r"(?:0x)?([0-9a-fA-F]{2})", s))


def prefix_expected_text(disp):
    if disp <= 0x7f:
        return "89 46 with modrm c7-mask 46"
    return "89 86 with modrm c7-mask 86"


def prefix_ok(bytes_s, disp):
    bs = parse_bytes(bytes_s)
    if len(bs) < 2:
        return False
    want = 0x46 if disp <= 0x7f else 0x86
    return bs[0] == 0x89 and (bs[1] & 0xC7) == want


def count_esi_brackets(ops_s, disp):
    n = 0
    for op in split_operands(ops_s):
        for expr in find_brackets(op):
            info = parse_bracket(expr)
            if info["disp"] == disp and info["base"] == "esi":
                n += 1
    return n


def parse_pe(path):
    with open(path, "rb") as f:
        head = f.read(0x1000)
    if head[:2] != b"MZ":
        raise RuntimeError("PE missing MZ")
    pe_off = struct.unpack_from("<I", head, 0x3c)[0]
    if head[pe_off:pe_off + 4] != b"PE\0\0":
        raise RuntimeError("PE missing PE signature")
    coff = pe_off + 4
    numsec = struct.unpack_from("<H", head, coff + 2)[0]
    size_opt = struct.unpack_from("<H", head, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", head, opt)[0]
    if magic == 0x10b:
        image_base = struct.unpack_from("<I", head, opt + 28)[0]
    elif magic == 0x20b:
        image_base = struct.unpack_from("<Q", head, opt + 24)[0]
    else:
        raise RuntimeError("unsupported PE optional magic")
    sec_off = opt + size_opt
    need = sec_off + numsec * 40
    if len(head) < need:
        with open(path, "rb") as f:
            f.seek(0)
            head = f.read(need)
    sections = []
    for i in range(numsec):
        o = sec_off + i * 40
        name, vs, va, rs, pr, _rel, _ln, _nrel, _nln, _ch = struct.unpack_from("<8sIIIIIIHHI", head, o)
        sections.append((name.rstrip(b"\0").decode("latin1"), vs, va, rs, pr))
    return image_base, sections


def map_va(image_base, sections, va, need=32):
    rva = va - image_base
    for name, vs, sec_va, rs, pr in sections:
        span = max(vs, rs)
        if rva >= sec_va and rva < sec_va + span:
            off = pr + (rva - sec_va)
            ok = off + need <= pr + rs
            return {"file_offset": off, "rva": rva, "section": name, "raw_ok": ok}
    return None


def anchor_line(role, va, image_base, sections, pe_bytes):
    m = map_va(image_base, sections, va, 32)
    if not m or not m["raw_ok"]:
        return "anchor\t" + role + "\t0x%x\tunmapped_or_raw_short" % va, False
    off = m["file_offset"]
    data = pe_bytes[off:off + 32]
    if len(data) < 32:
        return "anchor\t" + role + "\t0x%x\tshort_read" % va, False
    dword0 = struct.unpack_from("<I", data, 0)[0]
    s = "anchor\t%s\tva=0x%x\tfile_offset=0x%x\trva=0x%x\tsection=%s\tdword0=0x%08x\tbytes=%s" % (
        role, va, off, m["rva"], m["section"], dword0, " ".join("%02x" % b for b in data)
    )
    return s, True


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    pe_sha = sha256_file(PE)
    image_base, sections = parse_pe(PE)
    with open(PE, "rb") as f:
        pe_bytes = f.read()

    physical = 0
    parse_failures = 0
    esi_lines = 0
    non_esi_lines = 0
    tsv_h = hashlib.sha256()
    counts = {d: {"esi": Counter(), "non_esi": Counter()} for d in DISPS}
    base_counts = {d: Counter() for d in DISPS}
    outside30 = {d: [] for d in DISPS}
    outside_total = {d: 0 for d in DISPS}
    target_rows = {a: [] for a in TARGETS}
    fakes_found = set()

    with open(TSV, "rb") as f, open(ESI_TMP, "w", newline="\n", encoding="utf-8") as ef, open(NON_TMP, "w", newline="\n", encoding="utf-8") as nf:
        ef.write("kind\taddr\tbytes\tmnemonic\toperands\tclass\tdisp\tin_parent\tbase\n")
        nf.write("kind\taddr\tbytes\tmnemonic\toperands\tclass\tdisp\tin_parent\tbase\n")
        for raw in f:
            physical += 1
            tsv_h.update(raw)
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if line.endswith("\r"):
                line = line[:-1]
            parts = line.split("\t", 3)
            if len(parts) != 4:
                parse_failures += 1
                continue
            addr_s, bytes_s, mnem_s, ops_s = parts
            try:
                addr = parse_addr(addr_s)
            except Exception:
                parse_failures += 1
                continue
            bytes_s = clean(bytes_s)
            mnem_s = clean(mnem_s)
            ops_s = clean(ops_s)
            in_parent = PARENT_LO <= addr <= PARENT_HI
            if addr in FAKES:
                fakes_found.add(addr)
            if addr in TARGETS:
                target_rows[addr].append({
                    "bytes": bytes_s, "mnemonic": mnem_s, "operands": ops_s,
                    "class": "", "disp": TARGETS[addr], "in_parent": in_parent
                })
            op_parts = split_operands(ops_s)
            for op_idx, op in enumerate(op_parts):
                for expr in find_brackets(op):
                    info = parse_bracket(expr)
                    disp = info["disp"]
                    if disp not in DISPS:
                        continue
                    cls = classify(mnem_s, op_idx, len(op_parts))
                    bkt = bucket(cls)
                    base = info["base"]
                    row = "hit\t0x%x\t%s\t%s\t%s\t%s\t0x%x\t%s\t%s" % (
                        addr, bytes_s, mnem_s, ops_s, cls, disp, "yes" if in_parent else "no", base
                    )
                    if addr in TARGETS:
                        for rec in target_rows[addr]:
                            if not rec["class"]:
                                rec["class"] = cls
                    if base == "esi":
                        esi_lines += 1
                        ef.write(row + "\n")
                        counts[disp]["esi"][bkt] += 1
                        base_counts[disp]["esi|" + bkt] += 1
                        if not in_parent:
                            outside_total[disp] += 1
                            if len(outside30[disp]) < 30:
                                outside30[disp].append(row)
                    else:
                        non_esi_lines += 1
                        nf.write(row + "\n")
                        counts[disp]["non_esi"][bkt] += 1
                        base_counts[disp][base + "|" + bkt] += 1

    tsv_sha = tsv_h.hexdigest()

    target_lines = []
    all_target_match = True
    for addr in sorted(TARGETS):
        exp_disp = TARGETS[addr]
        recs = target_rows[addr]
        unique = len(recs) == 1
        if not unique:
            all_target_match = False
            target_lines.append("target\tva=0x%x\texp_disp=0x%x\tfound=%d\tunique=no\texpected_prefix=%s\tmatch=no" % (
                addr, exp_disp, len(recs), prefix_expected_text(exp_disp)
            ))
            continue
        r = recs[0]
        pfx = prefix_ok(r["bytes"], exp_disp)
        br = count_esi_brackets(r["operands"], exp_disp)
        ok = pfx and br >= 1 and r["class"] == "write" and r["in_parent"]
        if not ok:
            all_target_match = False
        target_lines.append(
            "target\tva=0x%x\texp_disp=0x%x\tfound=%d\tunique=yes\tbytes=%s\tmnemonic=%s\toperands=%s\tclass=%s\tin_parent=%s\tesi_bracket_matches=%d\texpected_prefix=%s\tprefix_ok=%s\tmatch=%s" % (
                addr, exp_disp, len(recs), r["bytes"], r["mnemonic"], r["operands"], r["class"],
                "yes" if r["in_parent"] else "no", br, prefix_expected_text(exp_disp),
                "yes" if pfx else "no", "yes" if ok else "no"
            )
        )

    anchors = []
    anchor_ok = True
    for va in sorted(TARGETS):
        line, ok = anchor_line("target", va, image_base, sections, pe_bytes)
        anchors.append(line)
        anchor_ok = anchor_ok and ok
    for va in FAKES:
        line, ok = anchor_line("negative_control", va, image_base, sections, pe_bytes)
        anchors.append(line)
        anchor_ok = anchor_ok and ok

    tsv_match = tsv_sha == EXPECTED_TSV
    pe_match = pe_sha == EXPECTED_PE
    image_base_ok = image_base == EXPECTED_IMAGE_BASE
    row_match = physical == EXPECTED_ROWS
    parse_ok = parse_failures == 0
    fake_absent = len(fakes_found) == 0
    target_unique = all(len(target_rows[a]) == 1 for a in TARGETS)

    esi_writes = sum(counts[d]["esi"]["write"] for d in DISPS)
    esi_reads = sum(counts[d]["esi"]["read"] for d in DISPS)
    esi_other = sum(counts[d]["esi"]["other"] for d in DISPS)
    non_writes = sum(counts[d]["non_esi"]["write"] for d in DISPS)
    non_reads = sum(counts[d]["non_esi"]["read"] for d in DISPS)
    non_other = sum(counts[d]["non_esi"]["other"] for d in DISPS)
    esi_total = esi_writes + esi_reads + esi_other
    non_total = non_writes + non_reads + non_other
    esi_outside = sum(outside_total.values())

    controls_ok = tsv_match and pe_match and image_base_ok and row_match and parse_ok and fake_absent and target_unique and all_target_match and anchor_ok
    if not controls_ok:
        verdict = "H3"
        verdict_reason = "controls_or_parse_not_stable"
    elif esi_total == 4 and esi_outside == 0 and esi_reads == 0 and esi_writes == 4 and all_target_match:
        verdict = "H2"
        verdict_reason = "four_exact_esi_writes_confined_to_parent_zero_esi_reads_zero_outside_esi_hits"
    else:
        verdict = "H1"
        verdict_reason = "additional_base_esi_hits_outside_parent_or_base_esi_reads_or_extra_base_esi_hits"

    result = []
    result.append("S323 R5 CARD A EVIDENCE")
    result.append("RUN role=executor family=hy4 provider=magpie-anthropic model=work/cn:hy4flash-free")
    result.append("HASH tsv_path=" + TSV)
    result.append("HASH tsv_expected=" + EXPECTED_TSV + " actual=" + tsv_sha + " match=" + ("yes" if tsv_match else "no"))
    result.append("HASH pe_path=" + PE)
    result.append("HASH pe_expected=" + EXPECTED_PE + " actual=" + pe_sha + " match=" + ("yes" if pe_match else "no"))
    result.append("HASH expectation_count=2 matched=" + str(int(tsv_match) + int(pe_match)) + " unmatched=" + str(2 - int(tsv_match) - int(pe_match)))
    result.append("COUNT physical_lines=%d expected=%d match=%s" % (physical, EXPECTED_ROWS, "yes" if row_match else "no"))
    result.append("COUNT parse_failures=%d" % parse_failures)
    result.append("COUNT unit=qualifying_bracketed_operand_occurrence a_row_may_emit_multiple_records")
    result.append("COUNT esi_hits_total=%d non_esi_hits_total=%d" % (esi_total, non_total))
    result.append("COUNT esi_writes=%d esi_reads=%d esi_other=%d" % (esi_writes, esi_reads, esi_other))
    result.append("COUNT non_esi_writes=%d non_esi_reads=%d non_esi_other=%d" % (non_writes, non_reads, non_other))
    result.append("PE image_base=0x%x expected=0x%x match=%s" % (image_base, EXPECTED_IMAGE_BASE, "yes" if image_base_ok else "no"))
    result.append("VERDICT " + verdict)
    result.append("VERDICT_REASON " + verdict_reason)
    result.append("POSITIVE_CONTROLS_BEGIN")
    result.append("CONTROL tsv_hash_match=" + ("yes" if tsv_match else "no"))
    result.append("CONTROL pe_hash_match=" + ("yes" if pe_match else "no"))
    result.append("CONTROL image_base_match=" + ("yes" if image_base_ok else "no"))
    result.append("CONTROL row_count_match=" + ("yes" if row_match else "no"))
    result.append("CONTROL parse_failure_zero=" + ("yes" if parse_ok else "no"))
    result.append("CONTROL target_rows_unique=" + ("yes" if target_unique else "no"))
    result.append("CONTROL four_targets_exact_match=" + ("yes" if all_target_match else "no"))
    result.append("CONTROL pe_anchors_mapped=" + ("yes" if anchor_ok else "no"))
    result.append("POSITIVE_CONTROLS_END")
    result.append("NEGATIVE_CONTROLS_BEGIN")
    result.append("CONTROL fake_addresses_found=" + ",".join("0x%x" % a for a in sorted(fakes_found)) if fakes_found else "CONTROL fake_addresses_found=none")
    result.append("CONTROL fake_addresses_absent=" + ("yes" if fake_absent else "no"))
    result.append("CONTROL esi_outside_parent_hits=%d" % esi_outside)
    result.append("CONTROL esi_reads=%d" % esi_reads)
    result.append("CONTROL output_cr_count=0 output_backtick_count=0 check=prewrite_asserted")
    result.append("NEGATIVE_CONTROLS_END")
    result.append("EXACT_TARGET_ROWS_BEGIN")
    result.extend(target_lines)
    result.append("EXACT_TARGET_ROWS_END")
    result.append("ESI_CENSUS_BEGIN")
    with open(ESI_TMP, "r", encoding="utf-8") as f:
        for line in f:
            result.append(line.rstrip("\n"))
    result.append("ESI_CENSUS_END")
    result.append("NON_ESI_CENSUS_BEGIN")
    with open(NON_TMP, "r", encoding="utf-8") as f:
        for line in f:
            result.append(line.rstrip("\n"))
    result.append("NON_ESI_CENSUS_END")
    result.append("COUNTS_BY_DISP_BEGIN")
    for d in DISPS:
        result.append(
            "disp=0x%x esi_write=%d esi_read=%d esi_other=%d non_esi_write=%d non_esi_read=%d non_esi_other=%d esi_outside_total=%d" % (
                d, counts[d]["esi"]["write"], counts[d]["esi"]["read"], counts[d]["esi"]["other"],
                counts[d]["non_esi"]["write"], counts[d]["non_esi"]["read"], counts[d]["non_esi"]["other"],
                outside_total[d]
            )
        )
    result.append("COUNTS_BY_DISP_END")
    result.append("BASE_BREAKDOWN_BEGIN")
    for d in DISPS:
        for key in sorted(base_counts[d]):
            result.append("disp=0x%x key=%s count=%d" % (d, key, base_counts[d][key]))
    result.append("BASE_BREAKDOWN_END")
    result.append("OUTSIDE_PARENT_ESI_FIRST30_BEGIN")
    for d in DISPS:
        result.append("disp=0x%x outside_total=%d listed=%d" % (d, outside_total[d], len(outside30[d])))
        result.extend(outside30[d] if outside30[d] else ["none"])
    result.append("OUTSIDE_PARENT_ESI_FIRST30_END")
    result.append("PE_ANCHORS_BEGIN")
    result.extend(anchors)
    result.append("PE_ANCHORS_END")

    result_text = "\n".join(result) + "\n"

    summary = []
    summary.append("S323 R5 CARD A SUMMARY")
    summary.append("VERDICT " + verdict)
    summary.append("VERDICT_REASON " + verdict_reason)
    summary.append("QUESTION outside_strict_parent_body_0x665647_0x667a26 base_esi_displacements_0x10_0x14_0x13e8_0x13ec_reads_or_writes")
    summary.append("HASH tsv_expected=" + EXPECTED_TSV)
    summary.append("HASH tsv_actual=" + tsv_sha)
    summary.append("HASH tsv_match=" + ("yes" if tsv_match else "no"))
    summary.append("HASH pe_expected=" + EXPECTED_PE)
    summary.append("HASH pe_actual=" + pe_sha)
    summary.append("HASH pe_match=" + ("yes" if pe_match else "no"))
    summary.append("HASH result_sha256=" + hashlib.sha256(result_text.encode("utf-8")).hexdigest())
    summary.append("HASH summary_sha256=excluded_self_referential")
    summary.append("HASH expectations_supplied=2 matched=" + str(int(tsv_match) + int(pe_match)) + " not_applicable=result_and_summary_have_no_supplied_expectation")
    summary.append("COUNT physical_lines=%d expected=%d match=%s parse_failures=%d" % (physical, EXPECTED_ROWS, "yes" if row_match else "no", parse_failures))
    summary.append("COUNT esi_hits_total=%d esi_writes=%d esi_reads=%d esi_other=%d esi_outside_parent=%d" % (esi_total, esi_writes, esi_reads, esi_other, esi_outside))
    summary.append("COUNT non_esi_hits_total=%d non_esi_writes=%d non_esi_reads=%d non_esi_other=%d" % (non_total, non_writes, non_reads, non_other))
    for d in DISPS:
        summary.append(
            "COUNT disp=0x%x esi_write=%d esi_read=%d esi_other=%d non_esi_write=%d non_esi_read=%d non_esi_other=%d esi_outside_total=%d" % (
                d, counts[d]["esi"]["write"], counts[d]["esi"]["read"], counts[d]["esi"]["other"],
                counts[d]["non_esi"]["write"], counts[d]["non_esi"]["read"], counts[d]["non_esi"]["other"],
                outside_total[d]
            )
        )
    summary.append("EXACT_TARGETS")
    summary.extend(target_lines)
    summary.append("PE_ANCHORS")
    summary.extend(anchors)
    summary.append("POSITIVE_CONTROLS tsv_hash=%s pe_hash=%s image_base=%s row_count=%s parse_zero=%s target_unique=%s target_exact=%s pe_anchors=%s" % (
        "yes" if tsv_match else "no", "yes" if pe_match else "no", "yes" if image_base_ok else "no",
        "yes" if row_match else "no", "yes" if parse_ok else "no", "yes" if target_unique else "no",
        "yes" if all_target_match else "no", "yes" if anchor_ok else "no"
    ))
    summary.append("NEGATIVE_CONTROLS fake_absent=%s esi_outside=%d esi_reads=%d output_cr_count=0 output_backtick_count=0 check=prewrite_asserted" % (
        "yes" if fake_absent else "no", esi_outside, esi_reads
    ))
    summary.append("TURN_BUDGET requested=80 actual=not_available_to_artifact")

    blobs = {"evidence.py": None, "result.txt": result_text, "SUMMARY_A.md": "\n".join(summary) + "\n"}
    try:
        with open(__file__, "rb") as f:
            blobs["evidence.py"] = f.read().decode("utf-8")
    except Exception:
        blobs["evidence.py"] = ""
    bad = []
    for name, text in blobs.items():
        if text is None:
            continue
        if "\r" in text or chr(96) in text:
            bad.append(name)
    if bad:
        raise RuntimeError("output sanity failed for " + ",".join(bad))

    with open(RESULT, "w", newline="\n", encoding="utf-8") as f:
        f.write(result_text)
    with open(SUMMARY, "w", newline="\n", encoding="utf-8") as f:
        f.write("\n".join(summary) + "\n")
    os.remove(ESI_TMP)
    os.remove(NON_TMP)
    print("VERDICT " + verdict)
    print("TSV_SHA " + tsv_sha + " match=" + ("yes" if tsv_match else "no"))
    print("PE_SHA " + pe_sha + " match=" + ("yes" if pe_match else "no"))
    print("LINES " + str(physical) + " expected=" + str(EXPECTED_ROWS) + " parse_failures=" + str(parse_failures))
    print("COUNTS esi_total=" + str(esi_total) + " esi_w=" + str(esi_writes) + " esi_r=" + str(esi_reads) + " esi_outside=" + str(esi_outside) + " non_esi_total=" + str(non_total))
    print("CONTROLS fake_absent=" + ("yes" if fake_absent else "no") + " target_unique=" + ("yes" if target_unique else "no") + " target_exact=" + ("yes" if all_target_match else "no") + " anchors=" + ("yes" if anchor_ok else "no"))
    print("FILES " + RESULT + " " + SUMMARY)


if __name__ == "__main__":
    main()
