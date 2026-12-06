#!/usr/bin/env python3
"""R440 Card B static evidence collector.

Read-only analysis of ra2bench/gamemd.exe. No process is started and no
whole-.text detail disassembly is performed. One run produces both the
full report and the short verdict next to this script.
"""
import hashlib
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_INVALID

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
VA_BD = 0x7CF7BD
VA_E8 = 0x7CF7E8
VA_CALLER = 0x7C93E8
VA_POS1 = 0x7CF761
IMAGE_BASE = 0x400000
FUNC_WINDOW = 0x180
CALLER_WINDOW = 0x100


def locate_root():
    p = Path(__file__).resolve()
    for c in [p.parent] + list(p.parents):
        if (c / "ra2bench" / "gamemd.exe").is_file():
            return c
    raise SystemExit("ERROR: cannot locate repository root containing ra2bench/gamemd.exe")


ROOT = locate_root()
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUTDIR = Path(__file__).resolve().parent
data = EXE.read_bytes()
file_size = len(data)
file_sha = hashlib.sha256(data).hexdigest()
OUT = []


def emit(line=""):
    OUT.append(str(line))


def hx(b):
    return bytes(b).hex()


def section_of(va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        name = s.Name.split(b"\x00")[0].decode("ascii", "replace")
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + span:
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            return name, off, s
    return None, None, None


def section_info(va, need):
    name, off, s = section_of(va)
    in_file = off is not None and off + need <= file_size
    in_raw = off is not None and s is not None and off + need <= s.PointerToRawData + s.SizeOfRawData
    ok = name == ".text" and in_file and in_raw
    emit("VA 0x%08X: section=%s raw=0x%X need=0x%X in_text=%s in_file=%s in_section_raw=%s section_check=%s" % (
        va, str(name), -1 if off is None else off, need, name == ".text", in_file, in_raw,
        "PASS" if ok else "FAIL"))
    if s is not None:
        emit("  section_record: Name=%s VirtualAddress=0x%X VirtualSize=0x%X PointerToRawData=0x%X SizeOfRawData=0x%X" % (
            name, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
    return name, off


def raw_at(va):
    _, off, _ = section_of(va)
    return off


def memkey(ins, op):
    b = ins.reg_name(op.mem.base) if op.mem.base != X86_REG_INVALID else "-"
    i = ins.reg_name(op.mem.index) if op.mem.index != X86_REG_INVALID else "-"
    return (b, i, op.mem.scale, op.mem.disp)


def keystr(k):
    return "[%s+%s*%d+0x%X]" % (k[0], k[1], k[2], k[3])


def op_access(op):
    return getattr(op, "access", 0)


emit("== FILE IDENTITY ==")
emit("path: %s" % EXE)
emit("size: %d" % file_size)
emit("sha256: %s" % file_sha)
emit("expected_sha256: %s" % EXPECTED_SHA)
identity_pass = file_sha == EXPECTED_SHA
emit("identity: %s" % ("PASS" if identity_pass else "FAIL"))

pe = pefile.PE(str(EXE), fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
emit("optional_header_ImageBase: 0x%08X" % ib)
emit("mapping_ImageBase: 0x%08X" % IMAGE_BASE)
emit("imagebase_match: %s" % ("PASS" if ib == IMAGE_BASE else "FAIL"))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

section_info(VA_BD, FUNC_WINDOW)
section_info(VA_E8, FUNC_WINDOW)
section_info(VA_CALLER, CALLER_WINDOW)

VERDICTS = []
RMW_LIST = []
CALLER_E8 = []


def analyze_function(label, va):
    emit("")
    emit("== FUNCTION %s @ 0x%08X ==" % (label, va))
    _, off = section_info(va, FUNC_WINDOW)
    entry16 = data[off:off + 16]
    emit("entry16: %s" % hx(entry16))
    code = data[off:off + FUNC_WINDOW]
    insns = list(md.disasm(code, va))
    emit("disassembled_bytes: %d instruction_count_total: %d" % (len(code), len(insns)))
    first_ret = None
    for n, ins in enumerate(insns):
        if ins.mnemonic.startswith("ret"):
            first_ret = n
            break
    if first_ret is None:
        emit("first_ret: NONE within bounded 0x%X-byte window" % FUNC_WINDOW)
        body = insns
        ret_va = None
        bc = sum(x.size for x in body)
        _, ext_off = section_info(va, 0x1000)
        ext_ret = next((x for x in md.disasm(data[ext_off:ext_off + 0x1000], va)
                        if x.mnemonic.startswith("ret")), None)
        if ext_ret is not None:
            ex = ext_off + ext_ret.address - va + ext_ret.size
            emit("extended_scan_0x1000_first_ret_VA: 0x%08X bytes=%s offset_from_entry=0x%X" % (
                ext_ret.address, hx(ext_ret.bytes), ext_ret.address - va))
            emit("extended_scan_first_byte_after_ret: %s" % hx(data[ex:ex + 8]))
        else:
            emit("extended_scan_0x1000_first_ret: NONE")
    else:
        r = insns[first_ret]
        body = insns[:first_ret + 1]
        bc = sum(x.size for x in body)
        ao = off + bc
        after = data[ao] if ao < file_size else None
        ret_va = r.address
        emit("first_ret_VA: 0x%08X" % r.address)
        emit("first_ret_bytes: %s mnemonic=%s operands=%s" % (hx(r.bytes), r.mnemonic, r.op_str))
        emit("body_byte_count: %d" % bc)
        emit("instruction_count: %d" % len(body))
        emit("first_byte_after_ret: %s" % (hx(bytes([after])) if after is not None else "EOF"))

    emit("-- body instructions (address, bytes, mnemonic, operands, marks) --")
    marked = []
    for ins in body:
        tags = []
        mops = []
        for op in ins.operands:
            if op.type == X86_OP_MEM:
                k = memkey(ins, op)
                acc = op_access(op)
                a = ""
                if acc & CS_AC_READ:
                    a += "R"
                if acc & CS_AC_WRITE:
                    a += "W"
                if not a:
                    a = "?"
                tags.append("MEM:%s:%s" % (keystr(k), a))
                mops.append((k, a, acc))
                if acc & CS_AC_WRITE:
                    tags.append("MEM_WRITE:%s" % keystr(k))
        if ins.mnemonic == "push":
            tags.append("PUSH")
        if ins.mnemonic == "pop":
            tags.append("POP")
        if ins.mnemonic == "call" or ins.mnemonic == "jmp":
            tags.append("FLOW")
        if ins.mnemonic == "call" and ins.bytes[:1] == b"\xe8":
            tags.append("DIRECT_E8_CALL")
        if ins.mnemonic == "call" and ins.bytes[:2] in (b"\xff\xd5", b"\xff\x15"):
            tags.append("INDIRECT_FF_CALL")
        tagstr = "|".join(tags)
        emit("0x%08X  %-20s  %-7s %-30s %s" % (
            ins.address, hx(ins.bytes), ins.mnemonic, ins.op_str, tagstr))
        if tags:
            marked.append((ins, tags, mops))

    emit("-- marked instructions exact bytes --")
    for ins, tags, mops in marked:
        emit("0x%08X bytes=%s tags=%s mem=%s" % (
            ins.address, hx(ins.bytes), ",".join(tags),
            ";".join("%s:%s" % (keystr(k), a) for k, a, _ in mops)))

    reads = 0
    writes = 0
    pure_r = 0
    pure_w = 0
    rk = {}
    wk = {}
    for ins in body:
        for op in ins.operands:
            if op.type == X86_OP_MEM:
                acc = op_access(op)
                k = memkey(ins, op)
                if acc & CS_AC_READ:
                    reads += 1
                    rk.setdefault(k, []).append(ins.address)
                    if not (acc & CS_AC_WRITE):
                        pure_r += 1
                if acc & CS_AC_WRITE:
                    writes += 1
                    wk.setdefault(k, []).append(ins.address)
                    if not (acc & CS_AC_READ):
                        pure_w += 1

    pushes = sum(1 for ins in body if ins.mnemonic == "push")
    pops = sum(1 for ins in body if ins.mnemonic == "pop")
    direct_e8 = sum(1 for ins in body if ins.mnemonic == "call" and ins.bytes[:1] == b"\xe8")
    indirect = sum(1 for ins in body if ins.mnemonic == "call" and ins.bytes[:2] in (b"\xff\xd5", b"\xff\x15"))
    jmpc = sum(1 for ins in body if ins.mnemonic == "jmp")

    rmw = []
    seen = set()
    for ins in body:
        for op in ins.operands:
            if op.type == X86_OP_MEM:
                acc = op_access(op)
                if (acc & CS_AC_READ) and (acc & CS_AC_WRITE):
                    k = memkey(ins, op)
                    item = (ins.address, hx(ins.bytes), "single_instruction_RW", keystr(k))
                    if item not in seen:
                        seen.add(item)
                        rmw.append(item)
    for k, waddrs in wk.items():
        if k in rk:
            for wa in waddrs:
                for ra in rk[k]:
                    if ra == wa:
                        continue
                    wo = raw_at(wa)
                    wb = hx(data[wo:wo + 8]) if wo is not None else "NA"
                    item = (wa, wb, "cross_instruction_pattern_RW_with_0x%08X" % ra, keystr(k))
                    if item not in seen:
                        seen.add(item)
                        rmw.append(item)
    rmw.sort(key=lambda x: x[0])
    RMW_LIST.extend([(label, va, x) for x in rmw])

    arg_prov = []
    for ins in body:
        for op in ins.operands:
            if op.type != X86_OP_REG or not (op_access(op) & CS_AC_WRITE):
                continue
            dst = ins.reg_name(op.reg)
            for src in ins.operands:
                if src.type == X86_OP_MEM:
                    sb = ins.reg_name(src.mem.base) if src.mem.base != X86_REG_INVALID else "-"
                    if sb in ("esp", "ebp"):
                        arg_prov.append((dst, ins.address, hx(ins.bytes), keystr(memkey(ins, src))))
    base_regs = sorted(set(k[0] for k in list(rk.keys()) + list(wk.keys()) if k[0] != "-"))

    emit("-- field activity tally --")
    emit("explicit_mem_read_operands: %d" % reads)
    emit("explicit_mem_write_operands: %d" % writes)
    emit("pure_read_operands: %d" % pure_r)
    emit("pure_write_operands: %d" % pure_w)
    emit("push_count: %d pop_count: %d jmp_count: %d" % (pushes, pops, jmpc))
    emit("direct_E8_calls: %d indirect_FFD5_or_FF15_calls: %d" % (direct_e8, indirect))
    emit("read_modify_write_pairs_same_pattern: %d" % len(rmw))
    emit("base_registers_used: %s" % (",".join(base_regs) if base_regs else "NONE"))
    emit("argument_pointer_provenance_hints:")
    if arg_prov:
        for d, a, b, p in arg_prov:
            emit("  reg=%s at 0x%08X bytes=%s source_pattern=%s" % (d, a, b, p))
    else:
        emit("  NONE")
    emit("-- read-modify-write candidates --")
    if rmw:
        for a, b, why, pat in rmw:
            emit("  0x%08X bytes=%s pattern=%s kind=%s" % (a, b, pat, why))
    else:
        emit("  NONE")

    if rmw:
        cls = "H2_SUPPORTED_STATE_UPDATING"
    elif writes == 0:
        cls = "H1_SUPPORTED_NO_MEMORY_WRITES"
    else:
        cls = "H1_SUPPORTED_WRITES_WITHOUT_FIELD_RMW"
    emit("classification: %s" % cls)
    VERDICTS.append((label, va, cls, len(rmw), reads, writes, direct_e8, indirect,
                     ret_va, bc, len(body), hx(entry16)))
    return cls


analyze_function("F_BD", VA_BD)
analyze_function("F_E8", VA_E8)

emit("")
emit("== CALLER WINDOW @ 0x%08X ==" % VA_CALLER)
_, c_off = section_info(VA_CALLER, CALLER_WINDOW)
c_code = data[c_off:c_off + CALLER_WINDOW]
cinsns = list(md.disasm(c_code, VA_CALLER))
emit("caller_disassembled_bytes: %d instruction_count: %d" % (len(c_code), len(cinsns)))
for i, ins in enumerate(cinsns):
    if ins.mnemonic == "call" and ins.bytes[:1] == b"\xe8":
        rel = struct.unpack("<i", ins.bytes[1:5])[0]
        nxt = ins.address + ins.size
        tgt = nxt + rel
        prev = []
        for p in reversed(cinsns[:i]):
            if p.mnemonic == "push":
                prev.append(p)
            else:
                break
        prev.reverse()
        emit("E8 caller=0x%08X bytes=%s rel32=0x%08X signed=%d arithmetic=0x%08X-(0x%08X+5)=0x%08X target=0x%08X" % (
            ins.address, hx(ins.bytes), rel & 0xFFFFFFFF, rel, tgt, ins.address, rel & 0xFFFFFFFF, tgt))
        for p in prev:
            emit("  preceding_push 0x%08X bytes=%s %s %s" % (p.address, hx(p.bytes), p.mnemonic, p.op_str))
        CALLER_E8.append((ins.address, bytes(ins.bytes), rel, tgt))
targets = [x[3] for x in CALLER_E8]
emit("direct_E8_count: %d" % len(CALLER_E8))

CONTROLS = []


def control(name, ok, detail):
    CONTROLS.append((name, bool(ok)))
    emit("CONTROL %s: %s :: %s" % (name, "PASS" if ok else "FAIL", detail))


b761 = data[raw_at(VA_POS1)]
control("positive_0x7CF761_ret_c3",
        b761 == 0xC3 and VA_POS1 < VA_E8,
        "byte@0x%08X=%s before_0x7CF7E8=%s" % (VA_POS1, hx(bytes([b761])), VA_POS1 < VA_E8))

e_off = raw_at(VA_CALLER)
c_entry = data[e_off:e_off + 5]
control("positive_0x7C93E8_entry_568b742408",
        c_entry == bytes.fromhex("568b742408"),
        "bytes=%s" % hx(c_entry))

f_off = raw_at(VA_BD)
fake_off = raw_at(VA_BD + 1)
real16 = data[f_off:f_off + 16]
fake16 = data[fake_off:fake_off + 16]
fi = None
try:
    fi = next(iter(md.disasm(data[fake_off:fake_off + 16], VA_BD + 1)), None)
except Exception as exc:
    emit("fake_target_disasm_error: %s" % exc)
control("negative_fake_target_0x7CF7BE",
        fake16 != real16,
        "fake16=%s real16=%s fake_first=%s" % (
            hx(fake16), hx(real16),
            "0x%08X %s %s" % (fi.address, fi.mnemonic, fi.op_str) if fi else "NA"))

bd_calls = [x for x in CALLER_E8 if x[3] == VA_BD]
if bd_calls:
    rel_bytes = struct.pack("<i", bd_calls[0][2])
    full_bytes = b"\xe8" + rel_bytes
    rel_count = data.count(rel_bytes)
    full_count = data.count(full_bytes)
    emit("E8_encoding_to_0x7CF7BD: caller=0x%08X bytes=%s rel32_bytes=%s" % (
        bd_calls[0][0], hx(bd_calls[0][1]), hx(rel_bytes)))
    emit("rel32_4byte_raw_count=%d full_5byte_raw_count=%d" % (rel_count, full_count))
else:
    rel_count = 0
    full_count = 0
    emit("E8_encoding_to_0x7CF7BD: NOT_FOUND in caller window")
control("negative_control_two_E8_rel32_occurrence",
        rel_count >= 1,
        "rel32_4byte_raw_count=%d full_5byte_raw_count=%d" % (rel_count, full_count))

target_checks = []
for want in (VA_BD, VA_E8):
    ok = want in targets
    target_checks.append(ok)
    emit("caller_target_check_0x%08X: %s" % (want, "PASS" if ok else "FAIL"))

n_ctrl = len(CONTROLS)
n_pass = sum(1 for _, ok in CONTROLS if ok)
emit("")
emit("total_controls: %d" % n_ctrl)
emit("total_pass: %d" % n_pass)
emit("all_controls_pass: %s" % ("PASS" if n_pass == n_ctrl else "FAIL"))
emit("caller_target_checks_all_pass: %s" % ("PASS" if all(target_checks) else "FAIL"))

report = "\n".join(OUT) + "\n"
report_path = OUTDIR / "result.txt"
report_path.write_bytes(report.encode("utf-8"))

sc = VERDICTS[0][2]
ec = VERDICTS[1][2]
if "H2" in sc or "H2" in ec:
    overall = "H2"
    reason = "at least one bounded body has a same-pattern read-modify-write on a memory operand"
else:
    overall = "H1"
    reason = "neither bounded body has a same-pattern read-modify-write on a memory operand"

s = []
s.append("# R440 Card B verdict")
s.append("")
s.append("file: %s" % EXE)
s.append("sha256: %s" % file_sha)
s.append("identity: %s" % ("PASS" if identity_pass else "FAIL"))
s.append("controls: %d total, %d PASS" % (n_ctrl, n_pass))
s.append("")
s.append("## Static findings")
for label, va, cls, nr, nrds, nwr, ne8, nind, rva, bc, ic, e16 in VERDICTS:
    s.append("- 0x%08X (%s): entry16=%s first_ret=%s body_bytes=%d instructions=%d class=%s rmw=%d mem_reads=%d mem_writes=%d direct_E8=%d indirect_FF=%d" % (
        va, label, e16,
        ("0x%08X" % rva) if rva is not None else "NONE",
        bc, ic, cls, nr, nrds, nwr, ne8, nind))
s.append("- caller 0x%08X: direct E8 targets %s; 0x7CF7BD=%s 0x7CF7E8=%s" % (
    VA_CALLER, ",".join("0x%08X" % t for t in targets),
    "PASS" if VA_BD in targets else "FAIL", "PASS" if VA_E8 in targets else "FAIL"))
s.append("")
s.append("## Read-modify-write candidates (first 12; full list in result.txt)")
if RMW_LIST:
    for label, va, (a, b, why, pat) in RMW_LIST[:12]:
        s.append("- %s 0x%08X bytes=%s pattern=%s kind=%s" % (label, a, b, pat, why))
    s.append("- total candidates: %d" % len(RMW_LIST))
else:
    s.append("- NONE")
s.append("")
s.append("## Verdict")
s.append("%s over H1: %s." % (overall, reason))
s.append("No runtime values, object identities, symbols or class names are inferred.")
summary = "\n".join(s) + "\n"
(OUTDIR / "SUMMARY_B.md").write_bytes(summary.encode("utf-8"))

print("report: %s" % report_path)
print("summary: %s" % (OUTDIR / "SUMMARY_B.md"))
print("controls: %d total, %d PASS" % (n_ctrl, n_pass))
print("verdict: %s" % overall)
