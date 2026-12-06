#!/usr/bin/env python3
import hashlib
import os
import re
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
PRIOR = os.path.join(ROOT, "_r359/cardA/result.txt")
OUT = os.path.join(ROOT, "_r360/cardB/result.txt")

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_PRIOR = "c441ce2662cdf98eb0b2008f5c446c16c3ce2b9f6fd63607a979afee3c725aff"
IMAGE_BASE_EXPECTED = 0x400000

SLICE_A = (0x77c930, 0x77c9a5)
SLICE_B = (0x77c9a0, 0x77c9d0)
FAKE_SLICE = (0x77c92e, 0x77c932)
GLOBALS = {
    0x00b76980: "0x00b76980",
    0x00b76984: "0x00b76984",
    0x00b76988: "0x00b76988",
}
FAKE_GLOBAL = 0x00b7697c


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_int(text):
    text = text.strip()
    if text.startswith("0x") or text.startswith("0X"):
        return int(text, 16)
    return int(text, 16)


def u32le(data, off):
    return int.from_bytes(data[off:off + 4], "little", signed=False)


class ParsedRow:
    __slots__ = ("addr", "raw", "addr_text", "bytes_text", "mnemonic", "operands", "line_no", "in_a", "in_b", "in_fake")

    def __init__(self, addr, raw, addr_text, bytes_text, mnemonic, operands, line_no):
        self.addr = addr
        self.raw = raw
        self.addr_text = addr_text
        self.bytes_text = bytes_text
        self.mnemonic = mnemonic
        self.operands = operands
        self.line_no = line_no
        self.in_a = SLICE_A[0] <= addr <= SLICE_A[1]
        self.in_b = SLICE_B[0] <= addr <= SLICE_B[1]
        self.in_fake = FAKE_SLICE[0] <= addr <= FAKE_SLICE[1]


def stream_tsv(path):
    rows = []
    physical = 0
    parse_failures = []
    last_addr = None
    monotonic_failure = None
    right_before = []
    with open(path, "r", encoding="utf-8", errors="strict", newline="") as f:
        for line_no, raw in enumerate(f, 1):
            physical += 1
            if addr := None:
                pass
            raw_no_nl = raw[:-1] if raw.endswith("\n") else raw
            if raw_no_nl.endswith("\r"):
                parse_failures.append((line_no, "CR", raw_no_nl[:80]))
                raw_no_nl = raw_no_nl[:-1]
            parts = raw_no_nl.split("\t")
            if len(parts) != 4:
                parse_failures.append((line_no, "FIELD_COUNT", raw_no_nl[:120]))
                continue
            addr_text, bytes_text, mnemonic, operands = parts
            try:
                addr = parse_int(addr_text)
            except Exception:
                parse_failures.append((line_no, "ADDR", raw_no_nl[:120]))
                continue
            if last_addr is not None and addr < last_addr:
                if monotonic_failure is None:
                    monotonic_failure = (line_no, hex(last_addr), hex(addr))
            last_addr = addr
            r = ParsedRow(addr, raw_no_nl, addr_text, bytes_text, mnemonic, operands, line_no)
            if r.in_a or r.in_b or r.in_fake or addr == SLICE_A[0] - 1 or addr == SLICE_A[1] + 1 or addr == SLICE_B[1] + 1:
                rows.append(r)
            if addr < SLICE_A[0] - 1:
                if len(right_before) < 3:
                    right_before.append(r)
                else:
                    right_before.pop(0)
    rows.sort(key=lambda r: (r.addr, r.line_no))
    return rows, physical, parse_failures, monotonic_failure


def parse_pe(path):
    with open(path, "rb") as f:
        data = f.read()
    failures = []
    if len(data) < 0x40 or data[:2] != b"MZ":
        failures.append("DOS_HEADER")
        return None, data, failures
    e_lfanew = u32le(data, 0x3c)
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        failures.append("PE_SIGNATURE")
        return None, data, failures
    coff = e_lfanew + 4
    machine = int.from_bytes(data[coff:coff + 2], "little")
    nsections = int.from_bytes(data[coff + 2:coff + 4], "little")
    opt_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    opt = coff + 20
    magic = int.from_bytes(data[opt:opt + 2], "little")
    if magic == 0x10b:
        image_base = u32le(data, opt + 28)
        pe32 = True
    elif magic == 0x20b:
        image_base = int.from_bytes(data[opt + 24:opt + 32], "little", signed=False)
        pe32 = False
    else:
        failures.append("OPTIONAL_MAGIC")
        return None, data, failures
    sections = []
    sec_off = opt + opt_size
    for i in range(nsections):
        s = sec_off + i * 40
        if s + 40 > len(data):
            failures.append("SECTION_TABLE")
            break
        name = data[s:s + 8].split(b"\0", 1)[0].decode("latin-1")
        vsize = u32le(data, s + 8)
        va = u32le(data, s + 12)
        raw_size = u32le(data, s + 16)
        raw_ptr = u32le(data, s + 20)
        sections.append({"name": name, "va": image_base + va, "vsize": vsize, "raw_pointer": raw_ptr, "raw_size": raw_size})
    return {"image_base": image_base, "pe32": pe32, "machine": machine, "nsections": nsections, "sections": sections}, data, failures


def section_for(pe, va):
    if not pe:
        return None
    for s in pe["sections"]:
        if s["va"] <= va < s["va"] + max(s["vsize"], s["raw_size"]):
            return s
    return None


def va_to_file_offset(pe, va):
    s = section_for(pe, va)
    if not s:
        return None
    delta = va - s["va"]
    if delta >= s["raw_size"]:
        return None
    return s["raw_pointer"] + delta


def pe_bytes_at(pe, data, va, n):
    off = va_to_file_offset(pe, va)
    if off is None or off + n > len(data):
        return None
    return data[off:off + n]


def row_bytes(row):
    return bytes.fromhex(row.bytes_text)


def encode_operand_global(row, target):
    b = row_bytes(row)
    needle = target.to_bytes(4, "little")
    return needle in b


def target_in_operand(operand, target):
    forms = [
        "0x%x" % target,
        "0x%08x" % target,
        "%08x" % target,
        "0x%X" % target,
    ]
    matches = []
    for form in forms:
        if re.search(r"(?<![0-9A-Fa-f])" + re.escape(form) + r"(?![0-9A-Fa-f])", operand):
            matches.append(form)
    return matches


def normalize_operand(row, target):
    forms = target_in_operand(row.operands, target)
    norm = row.operands
    for form in sorted(forms, key=len, reverse=True):
        norm = norm.replace(form, "GLOBAL")
    return norm


def jump_target(row):
    m = re.match(r"^0x([0-9A-Fa-f]+)$", row.operands.strip())
    if m:
        return int(m.group(1), 16)
    return None


def lea_scale(row):
    if row.mnemonic != "lea":
        return None
    m = re.search(r"\[([^\]]+)\]", row.operands)
    if not m:
        return None
    inner = m.group(1)
    if "+" not in inner:
        return None
    sm = re.search(r"\*\s*([1248])\b", inner)
    if sm:
        return int(sm.group(1))
    if re.search(r"\b(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", inner):
        return 1
    return None


def mov_zero_to_global(row, target):
    if row.mnemonic != "mov":
        return False
    op = row.operands.replace(" ", "")
    target_forms = ["0x%x" % target, "0x%08x" % target, "%08x" % target]
    if not any(("[" + tf + "]") in op for tf in target_forms):
        return False
    rhs = op.split(",", 1)
    if len(rhs) != 2:
        return False
    v = rhs[1].strip()
    return v in ("0", "0x0", "0x00", "0h")


def main():
    out = []
    def emit(s=""):
        out.append(str(s))

    emit("R360_CARD_B_EVIDENCE")
    emit("## 1 provenance and input controls")
    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    prior_sha = sha256_file(PRIOR)
    emit("tsv_path\t%s" % TSV)
    emit("pe_path\t%s" % PE)
    emit("prior_path\t%s" % PRIOR)
    emit("tsv_sha256\t%s" % tsv_sha)
    emit("tsv_expected_sha256\t%s" % EXP_TSV)
    emit("tsv_hash_match\t%s" % (tsv_sha == EXP_TSV))
    emit("pe_sha256\t%s" % pe_sha)
    emit("pe_expected_sha256\t%s" % EXP_PE)
    emit("pe_hash_match\t%s" % (pe_sha == EXP_PE))
    emit("prior_sha256\t%s" % prior_sha)
    emit("prior_expected_sha256\t%s" % EXP_PRIOR)
    emit("prior_hash_match\t%s" % (prior_sha == EXP_PRIOR))

    pe, data, pe_failures = parse_pe(PE)
    emit("pe_parse_failures\t%s" % (";".join(pe_failures) if pe_failures else "NONE"))
    if pe is None:
        emit("HARD_FAIL\tPE_PARSE")
        emit("VERDICT\tH3")
        with open(OUT, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(out) + "\n")
        return
    emit("pe_image_base\t0x%08x" % pe["image_base"])
    emit("pe_image_base_expected\t0x%08x" % IMAGE_BASE_EXPECTED)
    emit("pe_image_base_match\t%s" % (pe["image_base"] == IMAGE_BASE_EXPECTED))
    emit("pe_machine\t0x%04x" % pe["machine"])
    emit("pe32\t%s" % pe["pe32"])
    emit("pe_section_count\t%d" % pe["nsections"])
    for s in pe["sections"]:
        emit("pe_section\t%s\t0x%08x\t0x%08x\t0x%08x\t0x%08x" % (s["name"], s["va"], s["vsize"], s["raw_pointer"], s["raw_size"]))

    with open(PRIOR, "r", encoding="utf-8", errors="replace", newline="") as f:
        prior_text = f.read()
    has_77c93e = "0077c93e" in prior_text.lower() or "77c93e" in prior_text.lower()
    has_77c95c = "0077c95c" in prior_text.lower() or "77c95c" in prior_text.lower()
    emit("prior_window_line_presence\t0077c93e=%s\t0077c95c=%s" % (has_77c93e, has_77c95c))
    prior_ret_bounded = [line for line in prior_text.splitlines() if re.match(r"^row\s+\w+\s+0077c9", line)]
    emit("prior_row_lines_77c9xx\t%d" % len(prior_ret_bounded))

    rows, physical, tsv_failures, monotonic_failure = stream_tsv(TSV)
    emit("tsv_physical_rows\t%d" % physical)
    emit("tsv_expected_rows\t1392706")
    emit("tsv_rows_match\t%s" % (physical == 1392706))
    emit("tsv_parse_failures\t%d" % len(tsv_failures))
    for ln, kind, sample in tsv_failures[:20]:
        emit("tsv_parse_failure\t%d\t%s\t%s" % (ln, kind, sample))
    emit("tsv_monotonic_failure\t%s" % (monotonic_failure if monotonic_failure else "NONE"))

    def slice_rows(lo, hi):
        return [r for r in rows if lo <= r.addr <= hi]

    A = slice_rows(*SLICE_A)
    B = slice_rows(*SLICE_B)
    F = slice_rows(*FAKE_SLICE)
    emit("## 2 exact instruction slices")
    emit("slice\tA\t0x%08x\t0x%08x\trows=%d" % (*SLICE_A, len(A)))
    emit("slice\tB\t0x%08x\t0x%08x\trows=%d" % (*SLICE_B, len(B)))
    emit("slice\tFAKE\t0x%08x\t0x%08x\trows=%d" % (*FAKE_SLICE, len(F)))
    emit("address\tbytes\tmnemonic\toperands\tsection\tin_A\tin_B")
    seen = set()
    for r in sorted(A + B, key=lambda x: (x.addr, x.line_no)):
        if r.addr in seen:
            continue
        seen.add(r.addr)
        s = section_for(pe, r.addr)
        sec = s["name"] if s else "NONE"
        emit("%s\t%s\t%s\t%s\t%s\t%s\t%s" % (r.addr_text, r.bytes_text, r.mnemonic, r.operands, sec, r.in_a, r.in_b))

    emit("## 3 marked globals")
    globals_all = sorted(set(GLOBALS) | {FAKE_GLOBAL})
    for g in globals_all:
        label = GLOBALS.get(g, "FAKE")
        emit("global\t%s\t%s" % (label, "0x%08x" % g))
        refs = []
        for r in sorted(A + B, key=lambda x: (x.addr, x.line_no)):
            if not encode_operand_global(r, g):
                continue
            forms = target_in_operand(r.operands, g)
            norm = normalize_operand(r, g)
            rb = row_bytes(r)
            pfb = pe_bytes_at(pe, data, r.addr, len(rb))
            agree = pfb == rb
            refs.append((r, forms, norm, agree))
        emit("global_xrefs_in_slices\t%s\t%d" % (label, len(refs)))
        for r, forms, norm, agree in refs:
            s = section_for(pe, r.addr)
            sec = s["name"] if s else "NONE"
            emit("global_xref\t%s\t%s\tline=%d\tbytes=%s\tmnemonic=%s\toriginal=%s\tnormalized=%s\tforms=%s\tsection=%s\tpe_byte_agreement=%s" % (
                label, r.addr_text, r.line_no, r.bytes_text, r.mnemonic, r.operands, norm, ",".join(forms) if forms else "NONE", sec, agree))
    observed_global_xrefs = 0
    for r in A + B:
        for g in GLOBALS:
            if encode_operand_global(r, g):
                observed_global_xrefs += 1
    emit("observed_global_refs_total\t%d" % observed_global_xrefs)

    emit("## 4 calls, rets, jumps, lea scales, zero write")
    all_slice = sorted(A + B, key=lambda x: (x.addr, x.line_no))
    for kind in ("call", "ret"):
        selected = [r for r in all_slice if r.mnemonic == kind]
        emit("%s_rows\t%d" % (kind, len(selected)))
        for r in selected:
            emit("%s_row\t%s\t%s\t%s\tin_A=%s\tin_B=%s" % (kind, r.addr_text, r.bytes_text, r.operands, r.in_a, r.in_b))
    jump_rows = []
    for r in all_slice:
        if not r.mnemonic.startswith("j"):
            continue
        t = jump_target(r)
        if t is not None and (SLICE_A[0] <= t <= SLICE_A[1] or SLICE_B[0] <= t <= SLICE_B[1]):
            jump_rows.append((r, t))
    emit("jump_rows_with_target_in_slices\t%d" % len(jump_rows))
    for r, t in jump_rows:
        emit("jump_row\t%s\t%s\t%s\ttarget=0x%08x\tin_A=%s\tin_B=%s" % (r.addr_text, r.bytes_text, r.operands, t, r.in_a, r.in_b))
    back_edges = [(r, t) for r, t in jump_rows if t <= r.addr]
    emit("loop_back_edges\t%d" % len(back_edges))
    for r, t in back_edges:
        emit("loop_back_edge\t%s\t%s\ttarget=0x%08x" % (r.addr_text, r.operands, t))
    lea_rows = []
    for r in all_slice:
        sc = lea_scale(r)
        if sc is not None:
            lea_rows.append((r, sc))
    emit("lea_scaled_index_rows\t%d" % len(lea_rows))
    for r, sc in lea_rows:
        emit("lea_scaled_index\t%s\t%s\t%s\tscale=%d\tin_A=%s\tin_B=%s" % (r.addr_text, r.bytes_text, r.operands, sc, r.in_a, r.in_b))
    for g in GLOBALS:
        zrows = [r for r in all_slice if mov_zero_to_global(r, g)]
        emit("mov_imm0_write\t%s\t%d" % (GLOBALS[g], len(zrows)))
        for r in zrows:
            emit("mov_imm0_write_row\t%s\t%s\t%s\t%s\tin_A=%s\tin_B=%s" % (GLOBALS[g], r.addr_text, r.bytes_text, r.operands, r.in_a, r.in_b))

    emit("## 5 controls")
    hash_ok = (tsv_sha == EXP_TSV and pe_sha == EXP_PE and prior_sha == EXP_PRIOR)
    rows_ok = physical == 1392706
    section_ok = all(section_for(pe, r.addr) and section_for(pe, r.addr)["name"] == ".text" for r in A + B)
    pe_byte_ok = True
    for r in all_slice:
        rb = row_bytes(r)
        pfb = pe_bytes_at(pe, data, r.addr, len(rb))
        if pfb != rb:
            pe_byte_ok = False
            emit("pe_byte_mismatch_all_slice\t%s\t%s\t%s" % (r.addr_text, r.bytes_text, pfb.hex() if pfb else "NONE"))
    fake_global_xrefs = 0
    for r in F:
        if encode_operand_global(r, FAKE_GLOBAL) or target_in_operand(r.operands, FAKE_GLOBAL):
            fake_global_xrefs += 1
    fake_slice_calls = sum(1 for r in F if r.mnemonic == "call")
    fake_threshold = 10
    fake_threshold_pass = observed_global_xrefs < fake_threshold
    ctrl_hash = hash_ok
    ctrl_rows = rows_ok
    ctrl_pebyte = pe_byte_ok
    ctrl_section = section_ok
    ctrl_fake_global = fake_global_xrefs == 0
    ctrl_fake_slice = fake_slice_calls == 0
    ctrl_fake_threshold = fake_threshold_pass
    emit("control\thash_match\t%s" % ctrl_hash)
    emit("control\trow_count_match\t%s" % ctrl_rows)
    emit("control\tpe_byte_agreement_all_slice\t%s" % ctrl_pebyte)
    emit("control\tall_rows_in_text\t%s" % ctrl_section)
    emit("control\tfake_global_zero_xrefs\t%s\tcount=%d\texpected=0" % (ctrl_fake_global, fake_global_xrefs))
    emit("control\tfake_slice_no_call\t%s\tcount=%d\texpected=0" % (ctrl_fake_slice, fake_slice_calls))
    emit("control\tfake_threshold_unreachable\t%s\tobserved=%d\tthreshold=%d" % (ctrl_fake_threshold, observed_global_xrefs, fake_threshold))

    controls_ok = all([ctrl_hash, ctrl_rows, ctrl_pebyte, ctrl_section, ctrl_fake_global, ctrl_fake_slice, ctrl_fake_threshold])
    zero_write_80 = any(mov_zero_to_global(r, 0x00b76980) for r in all_slice)
    mov_eax_80 = any(r.mnemonic == "mov" and normalize_operand(r, 0x00b76980).replace(" ", "").startswith("dwordptr[GLOBAL],eax") for r in A)
    count_regs = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
    second_fn = [r for r in all_slice if 0x77c960 <= r.addr <= 0x77c99d]
    read_80_as_count = any(r.mnemonic == "mov" and normalize_operand(r, 0x00b76980).replace(" ", "") in ("eax,dwordptr[GLOBAL]", "ecx,dwordptr[GLOBAL]") for r in second_fn)
    read_88_as_ptr = any(r.mnemonic == "mov" and ",dwordptr[GLOBAL]" in normalize_operand(r, 0x00b76988).replace(" ", "") for r in second_fn)
    h1 = zero_write_80 and mov_eax_80 and read_80_as_count and read_88_as_ptr and any(sc == 4 for _, sc in lea_rows)
    h2 = not zero_write_80 and not any(sc == 4 for _, sc in lea_rows)
    if not controls_ok:
        verdict = "H3"
    elif h1:
        verdict = "H1"
    elif h2:
        verdict = "H2"
    else:
        verdict = "H3"
    emit("## 6 decision")
    emit("zero_write_0x00b76980_present\t%s" % zero_write_80)
    emit("mov_eax_to_0x00b76980_present\t%s" % mov_eax_80)
    emit("read_0x00b76980_as_count_present\t%s" % read_80_as_count)
    emit("read_0x00b76988_as_pointer_present\t%s" % read_88_as_ptr)
    emit("lea_scale4_present\t%s" % any(sc == 4 for _, sc in lea_rows))
    emit("controls_all_pass\t%s" % controls_ok)
    emit("VERDICT\t%s" % verdict)

    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print("wrote", OUT, "lines", len(out), "verdict", verdict)


if __name__ == "__main__":
    main()
