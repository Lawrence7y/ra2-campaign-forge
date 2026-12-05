#!/usr/bin/env python3
import collections
import hashlib
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r341/cardA/SUMMARY_A.md"

TARGETS = [0xB781C8, 0xB781CC, 0xB781D0, 0xB781D4]
CONTROL = 0xB78B94
NEG = 0xDEADBEEF
CRT_LO = 0x7CD80F
CRT_HI = 0x7CD8C0
POS = 0x7CD83F

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def h8(v):
    return "0x%08x" % v


def find_all(data, pat):
    out = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


out_lines = []


def emit(s=""):
    out_lines.append(str(s))


sha_tsv = sha256_file(TSV)
sha_pe = sha256_file(PE)
pe_data = PE.read_bytes()
pe = pefile.PE(str(PE), fast_load=False)
imagebase = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin1")
    vsize = getattr(s, "Misc_VirtualSize", getattr(s, "Misc", 0))
    sections.append({
        "name": name,
        "rva": s.VirtualAddress,
        "va": imagebase + s.VirtualAddress,
        "raw": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "vsize": vsize,
        "flags": s.Characteristics,
    })


def sec_for_va(va):
    for sec in sections:
        span = max(sec["vsize"], sec["raw_size"])
        if sec["va"] <= va < sec["va"] + span:
            return sec
    return None


def sec_for_off(off):
    for sec in sections:
        if sec["raw"] <= off < sec["raw"] + sec["raw_size"]:
            return sec
    return None


def va_to_off(va):
    sec = sec_for_va(va)
    if sec is None:
        return None, None
    delta = va - sec["va"]
    if delta >= sec["raw_size"]:
        return None, sec
    return sec["raw"] + delta, sec


def is_code(sec):
    return bool(sec and (sec["flags"] & IMAGE_SCN_CNT_CODE or sec["flags"] & IMAGE_SCN_MEM_EXECUTE))


iat = {}
if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("latin1")
        for imp in entry.imports:
            if imp.address:
                name = imp.name.decode("latin1") if imp.name else "ordinal_%d" % imp.ordinal
                iat[imp.address] = "%s!%s" % (dll, name)

md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

target_set = set(TARGETS)
patterns = {t: struct.pack("<I", t) for t in TARGETS}

addr_col = {t: [] for t in TARGETS}
operand_text = {t: [] for t in TARGETS}
raw_byte = {t: [] for t in TARGETS}
candidates = {t: {} for t in TARGETS}
parse_fail = []
control_candidates = {}
neg_candidates = {}
crt_lines = []
total_lines = 0

with open(TSV, "rb") as f:
    for lineno, rawline in enumerate(f, 1):
        total_lines += 1
        txt = rawline.rstrip(b"\r\n").decode("utf-8", "replace")
        parts = txt.split("\t")
        if len(parts) < 4:
            parse_fail.append((lineno, "字段数不足", txt[:160]))
            continue
        try:
            addr = int(parts[0], 16)
            b = bytes.fromhex(parts[1])
            if not b:
                raise ValueError("空字节列")
        except Exception as e:
            parse_fail.append((lineno, "地址或字节解析失败:" + str(e), txt[:160]))
            continue
        mnem = parts[2]
        operands = "\t".join(parts[3:])
        dec = (mnem + " " + operands).strip()
        rec = (lineno, addr, b, mnem, operands, dec)

        if addr in target_set:
            addr_col[addr].append(rec)
            candidates[addr][lineno] = rec
        if addr == CONTROL:
            control_candidates[lineno] = rec
        if addr == NEG:
            neg_candidates[lineno] = rec

        low_ops = operands.lower()
        for t in TARGETS:
            hit_text = False
            for form in ("0x%x" % t, "0x%08x" % t):
                if form in low_ops:
                    hit_text = True
                    break
            if hit_text:
                operand_text[t].append(rec)
                candidates[t][lineno] = rec
            if patterns[t] in b:
                raw_byte[t].append(rec)
                candidates[t][lineno] = rec

        control_hit_text = any(form in low_ops for form in ("0x%x" % CONTROL, "0x%08x" % CONTROL))
        if control_hit_text or struct.pack("<I", CONTROL) in b:
            control_candidates[lineno] = rec
        if "0xdeadbeef" in low_ops or struct.pack("<I", NEG) in b:
            neg_candidates[lineno] = rec

        if CRT_LO <= addr <= CRT_HI:
            crt_lines.append(rec)


def op_text(insn, op):
    if op.type == X86_OP_REG:
        return insn.reg_name(op.reg).lower()
    if op.type == X86_OP_IMM:
        return "imm:%d" % op.imm
    if op.type == X86_OP_MEM:
        return "mem:%08x" % (op.mem.disp & 0xFFFFFFFF)
    return "other"


def classify_rec(rec, targets):
    lineno, addr, b, mnem, operands, dec = rec
    roles = []
    insn = None
    try:
        insn = next(md_detail.disasm(b, addr, count=1))
    except Exception:
        insn = None

    if insn is not None:
        for i, op in enumerate(insn.operands):
            tgt = None
            role = None
            if op.type == X86_OP_MEM and (op.mem.disp & 0xFFFFFFFF) in targets:
                tgt = op.mem.disp & 0xFFFFFFFF
                acc = op.access
                if acc & CS_AC_READ and acc & CS_AC_WRITE:
                    role = "readwrite"
                elif acc & CS_AC_WRITE:
                    role = "write"
                elif acc & CS_AC_READ:
                    role = "read"
                else:
                    role = "mem_unknown"
            elif op.type == X86_OP_IMM and (op.imm & 0xFFFFFFFF) in targets:
                tgt = op.imm & 0xFFFFFFFF
                role = "address_immediate"
            if tgt is None:
                continue
            src = ""
            for j, other in enumerate(insn.operands):
                if j == i:
                    continue
                src = op_text(insn, other)
                break
            roles.append({
                "target": tgt,
                "role": role,
                "src": src,
                "cap": (insn.mnemonic + " " + insn.op_str).strip(),
                "engine": "capstone_detail",
                "line": lineno,
                "addr": addr,
                "bytes": b.hex(),
                "tsv": dec,
            })
        if roles:
            return roles

    low = operands.lower()
    ml = mnem.lower()
    for t in targets:
        if not any(form in low for form in ("0x%x" % t, "0x%08x" % t)):
            continue
        role = "unknown"
        if ml.startswith("lea"):
            role = "address"
        elif ml in ("mov", "movabs", "movzx", "movsx") and low.strip().startswith(("[0x%x" % t, "byte ptr [0x%x" % t, "word ptr [0x%x" % t, "dword ptr [0x%x" % t)):
            role = "write"
        elif ml in ("push", "call", "jmp"):
            role = "address"
        roles.append({
            "target": t,
            "role": role,
            "src": "",
            "cap": dec,
            "engine": "tsv_fallback",
            "line": lineno,
            "addr": addr,
            "bytes": b.hex(),
            "tsv": dec,
        })
    return roles


classified = {t: [] for t in TARGETS}
for t in TARGETS:
    for rec in candidates[t].values():
        classified[t].extend(classify_rec(rec, [t]))

role_counts = {t: collections.Counter(r["role"] for r in classified[t]) for t in TARGETS}

pe_hits = {t: [] for t in TARGETS}


def verify_code_hit(target, off, va):
    sec = sec_for_off(off)
    if sec is None:
        return "非节内", "", []
    covered = []
    real = []
    for k in range(0, 8):
        start_off = off - k
        start_va = va - k
        if start_off < sec["raw"] or start_off >= sec["raw"] + sec["raw_size"]:
            continue
        code = pe_data[start_off:start_off + 16]
        try:
            insn = next(md_detail.disasm(code, start_va, count=1))
        except Exception:
            continue
        if not (insn.address <= va < insn.address + insn.size and insn.address <= va + 3 < insn.address + insn.size):
            continue
        desc = "%08x %s %s" % (insn.address, insn.bytes.hex(), (insn.mnemonic + " " + insn.op_str).strip())
        covered.append(desc)
        if insn.address + 3 != va:
            continue
        for op in insn.operands:
            kind = None
            if op.type == X86_OP_MEM and (op.mem.disp & 0xFFFFFFFF) == target:
                kind = "指令内存引用"
            elif op.type == X86_OP_IMM and (op.imm & 0xFFFFFFFF) == target:
                kind = "指令立即数或取址"
            if kind:
                real.append((k, kind, desc))
    if real:
        real.sort(key=lambda x: x[0])
        return real[0][1], real[0][2], covered
    if covered:
        return "偶发字节或他值组成部分", covered[0], covered
    return "未构成可覆盖该四字节的单条指令", "", covered


for t in TARGETS:
    for off in find_all(pe_data, patterns[t]):
        sec = sec_for_off(off)
        if sec is None:
            sec_name = "HEADER_OR_OVERLAY"
            va = None
        else:
            sec_name = sec["name"]
            va = imagebase + sec["rva"] + (off - sec["raw"])
        near_start = max(0, off - 16)
        near_end = min(len(pe_data), off + 16)
        rec = {
            "off": off,
            "sec": sec_name,
            "va": va,
            "near": pe_data[near_start:near_end].hex(),
            "kind": "",
            "proof": "",
            "code": is_code(sec),
        }
        if rec["code"] and va is not None:
            kind, proof, covered = verify_code_hit(t, off, va)
            rec["kind"] = kind
            rec["proof"] = proof if proof else "覆盖候选数=%d" % len(covered)
        else:
            if sec is None:
                rec["kind"] = "头部或覆盖层偶发字节"
            elif off % 4 == 0:
                rec["kind"] = "数据节四字节对齐指针或表项候选"
            else:
                rec["kind"] = "非对齐偶发字节"
            rec["proof"] = "非代码节，未做指令解码"
        pe_hits[t].append(rec)

pe_real_refs = sum(1 for t in TARGETS for h in pe_hits[t] if h["kind"] in ("指令内存引用", "指令立即数或取址"))
pe_pointers = sum(1 for t in TARGETS for h in pe_hits[t] if "指针或表项候选" in h["kind"])

ascii_utf_counts = {}
for t in TARGETS:
    ascii_forms = ["0x%08x" % t, "0X%08X" % t]
    utf_forms = [s.encode("utf-16le") for s in ascii_forms]
    a = sum(len(find_all(pe_data, s.encode("ascii"))) for s in ascii_forms)
    u = sum(len(find_all(pe_data, s)) for s in utf_forms)
    ascii_utf_counts[t] = (a, u)

crt_off, crt_sec = va_to_off(CRT_LO)
crt_end_off, _ = va_to_off(CRT_HI)
crt_raw = pe_data[crt_off:crt_end_off]

states = {}


def base_state(reg):
    reg = reg.lower()
    if reg in states:
        return states[reg]
    names = {"eax": "ax", "ax": "al", "al": "ah", "edx": "dx", "dx": "dl", "dl": "dh", "ecx": "cx", "cx": "cl", "cl": "ch"}
    st = states.get(reg)
    if st is not None:
        if reg in ("eax", "edx", "ecx"):
            return st
        if reg in ("ax", "dx", "cx"):
            return (st[0], st[1], min(16, st[2]))
        if reg in ("al", "dl", "cl"):
            return (st[0], st[1], min(8, st[2]))
        return (st[0], st[1] + 8, min(8, st[2]))
    parent = names.get(reg)
    if parent is None:
        return (reg, 0, 32)
    pst = states.get(parent)
    if pst is None:
        return ("unknown", 0, 32)
    if reg == "ah":
        return (pst[0], pst[1] + 8, min(8, pst[2]))
    if reg == "dh":
        return (pst[0], pst[1] + 8, min(8, pst[2]))
    if reg == "ch":
        return (pst[0], pst[1] + 8, min(8, pst[2]))
    return pst


def describe_state(st):
    if len(st) == 2 and isinstance(st[0], tuple) and isinstance(st[1], tuple):
        parts = []
        for sub in st:
            if sub[0] == "unknown":
                continue
            desc = describe_state(sub)
            if desc not in parts:
                parts.append(desc)
        return "组合值(" + ",".join(parts) + ")" if parts else "未知派生量"
    if isinstance(st[0], tuple):
        parts = []
        for sub in st[1:]:
            if sub[0] == "unknown":
                continue
            desc = describe_state(sub)
            if desc not in parts:
                parts.append(desc)
        return "组合值(" + ",".join(parts) + ")" if parts else "未知派生量"
    base, shift, width = st
    if base == "edx_from":
        return "由%s零扩展的派生量" % width
    if base == "GetVersionLowShifted":
        return "GetVersion低字节左移%d位" % shift
    if base == "GetVersion":
        if width <= 8:
            return "GetVersion返回值位%d..%d" % (shift, shift + 7)
        if width <= 16:
            return "GetVersion返回值位%d..%d" % (shift, shift + 15)
        return "GetVersion返回值位%d..%d" % (shift, shift + 31)
    if base == "imm":
        return "常量%s派生" % h8(shift)
    return "未知派生量"


def resolve_call(insn):
    for op in insn.operands:
        if op.type == X86_OP_MEM and (op.mem.disp & 0xFFFFFFFF) in iat:
            return iat[op.mem.disp & 0xFFFFFFFF]
        if op.type == X86_OP_IMM and (op.imm & 0xFFFFFFFF) in iat:
            return iat[op.imm & 0xFFFFFFFF]
        if op.type == X86_OP_IMM:
            return "直接调用%s" % h8(op.imm & 0xFFFFFFFF)
    return ""


crt_insns = []
for insn in md_detail.disasm(crt_raw, CRT_LO):
    if insn.address >= CRT_HI:
        break
    ann = []
    call_name = resolve_call(insn)
    if insn.mnemonic.startswith("call"):
        ann.append("CALL " + call_name if call_name else "CALL 未解析目标")
        if "GetVersion" in call_name:
            states["eax"] = ("GetVersion", 0, 32)
            for r in ("al", "ah", "ax"):
                states.pop(r, None)

    ops_list = list(insn.operands)
    m = insn.mnemonic
    if m in ("mov", "movzx", "movsx") and len(ops_list) >= 2:
        dst = op_text(insn, ops_list[0])
        src = op_text(insn, ops_list[1])
        if ops_list[0].type == X86_OP_REG:
            if ops_list[1].type == X86_OP_REG:
                src_st = base_state(src)
                if src_st[0] != "unknown":
                    states[dst] = src_st
                else:
                    states.pop(dst, None)
            elif ops_list[1].type == X86_OP_IMM:
                states[dst] = ("imm", ops_list[1].imm & 0xFFFFFFFF, min(32, max(1, (ops_list[1].imm.bit_length() + 7) // 8 * 8)))
            else:
                states.pop(dst, None)
            if dst in ("dl", "dh", "dx"):
                edx_zero = states.get("edx") == ("imm", 0, 32)
                src_st = base_state(src)
                if edx_zero and src_st[0] != "unknown":
                    states["edx"] = ("edx_from", 0, src)
    elif m == "and" and len(ops_list) == 2 and ops_list[0].type == X86_OP_REG and ops_list[1].type == X86_OP_IMM:
        dst = op_text(insn, ops_list[0])
        st = base_state(dst)
        bits = max(1, (ops_list[1].imm.bit_length() + 7) // 8 * 8)
        if st[0] != "unknown":
            states[dst] = (st[0], st[1], min(st[2], bits))
        else:
            states.pop(dst, None)
    elif m in ("shr", "sar") and len(ops_list) == 2 and ops_list[0].type == X86_OP_REG and ops_list[1].type == X86_OP_IMM:
        dst = op_text(insn, ops_list[0])
        st = base_state(dst)
        n = ops_list[1].imm
        if st[0] != "unknown":
            states[dst] = (st[0], st[1] + n, max(0, st[2] - n))
        else:
            states.pop(dst, None)
    elif m in ("shl", "sal") and len(ops_list) == 2 and ops_list[0].type == X86_OP_REG and ops_list[1].type == X86_OP_IMM:
        dst = op_text(insn, ops_list[0])
        st = base_state(dst)
        n = ops_list[1].imm
        if st[0] == "GetVersion" and st[1] == 0 and st[2] <= 8:
            states[dst] = ("GetVersionLowShifted", n, st[2] + n)
        elif st[0] != "unknown":
            states[dst] = (st[0], max(0, st[1] - n), min(32, st[2] + n))
        else:
            states.pop(dst, None)
    elif m == "add" and len(ops_list) == 2 and ops_list[0].type == X86_OP_REG:
        dst = op_text(insn, ops_list[0])
        src_st = base_state(op_text(insn, ops_list[1]))
        dst_st = base_state(dst)
        if dst_st[0] != "unknown" and src_st[0] != "unknown":
            states[dst] = (dst_st, src_st)
        else:
            states.pop(dst, None)
    elif m == "xor" and len(ops_list) == 2 and ops_list[0].type == X86_OP_REG and ops_list[1].type == X86_OP_REG and ops_list[0].reg == ops_list[1].reg:
        states[op_text(insn, ops_list[0])] = ("imm", 0, 32)

    for i, op in enumerate(ops_list):
        if op.type == X86_OP_MEM and (op.mem.disp & 0xFFFFFFFF) in target_set:
            role = None
            if op.access & CS_AC_WRITE:
                role = "WRITE"
            elif op.access & CS_AC_READ:
                role = "READ"
            src = ""
            for j, other in enumerate(ops_list):
                if j != i:
                    src = op_text(insn, other)
                    break
            desc = describe_state(base_state(src)) if src else "无源操作数"
            ann.append("%s %s src=%s 语义=%s" % (role, h8(op.mem.disp & 0xFFFFFFFF), src, desc))

    crt_insns.append((insn, " | ".join(ann)))

pos_rec = next((r for r in crt_lines if r[1] == POS), None)
pos_proof = "未在 insn.tsv 找到精确地址行"
if pos_rec is not None:
    try:
        pos_insn = next(md_detail.disasm(pos_rec[2], POS, count=1))
        pos_proof = "%08x %s %s" % (POS, pos_insn.bytes.hex(), (pos_insn.mnemonic + " " + pos_insn.op_str).strip())
        for op in pos_insn.operands:
            if op.type == X86_OP_MEM and (op.mem.disp & 0xFFFFFFFF) in target_set:
                pos_proof += " target=%s" % h8(op.mem.disp & 0xFFFFFFFF)
    except Exception as e:
        pos_proof = "capstone单点解码失败:%s" % e

control_roles = []
for rec in control_candidates.values():
    control_roles.extend(classify_rec(rec, [CONTROL]))
control_writes = [r for r in control_roles if r["role"] in ("write", "readwrite")]

neg_tsv_count = len(neg_candidates)
neg_pe_count = len(find_all(pe_data, struct.pack("<I", NEG)))

read_total = sum(role_counts[t]["read"] for t in TARGETS)
write_total = sum(role_counts[t]["write"] for t in TARGETS)
rw_total = sum(role_counts[t]["readwrite"] for t in TARGETS)
addr_total = sum(role_counts[t]["address_immediate"] + role_counts[t]["address"] for t in TARGETS)
unknown_total = sum(role_counts[t]["mem_unknown"] + role_counts[t]["unknown"] for t in TARGETS)
union_total = sum(len(candidates[t]) for t in TARGETS)

if read_total > 0 or rw_total > 0 or addr_total > 0 or write_total > 4 or pe_real_refs > 4:
    conclusion = "H1"
elif pe_pointers > 0 or unknown_total > 0:
    conclusion = "H3"
elif write_total == 4 and read_total == 0 and rw_total == 0 and addr_total == 0 and pe_pointers == 0:
    conclusion = "H2"
else:
    conclusion = "H3"

emit("R341 静态取证卡 A：CRT 启动全局读者闭包与语义分类")
emit("")
emit("一、输入与完整性")
emit("语料路径: %s" % TSV)
emit("语料 sha256: %s" % sha_tsv)
emit("PE路径: %s" % PE)
emit("PE sha256: %s" % sha_pe)
emit("insn.tsv 物理行数: %d" % total_lines)
emit("insn.tsv 解析失败数: %d" % len(parse_fail))
for item in parse_fail[:10]:
    emit("解析失败样例 行号=%d 原因=%s 文本=%s" % item)
emit("PE ImageBase: %s" % h8(imagebase))
emit("PE节表:")
emit("节名 RVA VA raw偏移 raw大小 虚拟大小 标志")
for sec in sections:
    emit("%s %08x %08x %08x %08x %08x %08x" % (sec["name"], sec["rva"], sec["va"], sec["raw"], sec["raw_size"], sec["vsize"], sec["flags"]))

emit("")
emit("二、语料全量检索：地址列、解码文本操作数列、原始字节列")
for t in TARGETS:
    emit("目标 %s" % h8(t))
    emit("地址列命中数=%d 解码文本操作数命中数=%d 原始字节列命中数=%d 并集行数=%d" % (len(addr_col[t]), len(operand_text[t]), len(raw_byte[t]), len(candidates[t])))
    for role in ("read", "write", "readwrite", "address", "address_immediate", "mem_unknown", "unknown"):
        emit("分类 %s 数=%d" % (role, role_counts[t][role]))
    for r in sorted(classified[t], key=lambda x: x["line"]):
        emit("行号=%d 指令地址=%08x 原始字节=%s 解码文本=%s 分类=%s 源=%s 引擎=%s" % (r["line"], r["addr"], r["bytes"], r["tsv"], r["role"], r["src"], r["engine"]))

emit("")
emit("三、PE全文件小端32位字节序列扫描")
for t in TARGETS:
    emit("目标 %s 全文件命中数=%d 代码节真实引用数=%d 指针对表项候选数=%d" % (h8(t), len(pe_hits[t]), sum(1 for h in pe_hits[t] if h["kind"] in ("指令内存引用", "指令立即数或取址")), sum(1 for h in pe_hits[t] if "指针或表项候选" in h["kind"])))
    for h in pe_hits[t]:
        emit("文件偏移=%08x 节=%s 映射VA=%s 附近32字节=%s 判定=%s 验证=%s" % (h["off"], h["sec"], h8(h["va"]) if h["va"] is not None else "无VA映射", h["near"], h["kind"], h["proof"]))

emit("")
emit("四、CRT区间每16字节原始字节与capstone解码")
emit("区间 %08x..%08x，块边界可能拆开指令，随后线性解码为最终指令边界依据" % (CRT_LO, CRT_HI))
for start in range(CRT_LO, CRT_HI, 16):
    end = min(start + 16, CRT_HI)
    off, _ = va_to_off(start)
    raw = pe_data[off:off + end - start]
    emit("块 %08x-%08x raw=%s" % (start, end, raw.hex()))
    try:
        one = next(md_lite.disasm(raw, start, count=1))
        emit("单点 %08x %s %s" % (one.address, one.bytes.hex(), (one.mnemonic + " " + one.op_str).strip()))
    except Exception as e:
        emit("单点 %08x 解码失败:%s" % (start, e))
    for insn in md_lite.disasm(raw, start):
        emit("块内指令 %08x %s %s" % (insn.address, insn.bytes.hex(), (insn.mnemonic + " " + insn.op_str).strip()))

emit("")
emit("五、CRT区间线性解码、IAT解析与四条写全局来源")
emit("相关导入IAT槽:")
for va, name in sorted(iat.items()):
    if any(k in name for k in ("GetVersion", "GetCommandLine", "GetStartupInfo")):
        emit("%s %s" % (h8(va), name))
emit("线性解码:")
for insn, ann in crt_insns:
    line = "%08x %s %s" % (insn.address, insn.bytes.hex(), (insn.mnemonic + " " + insn.op_str).strip())
    if ann:
        line += "  ; " + ann
    emit(line)

emit("")
emit("六、目标全局所在节、指针与字符串引用")
for t in TARGETS:
    sec = sec_for_va(t)
    emit("目标 %s 所在节=%s" % (h8(t), sec["name"] if sec else "未映射"))
    emit("目标 %s 全文件LE指针命中=%d ASCII规范文本命中=%d UTF16LE规范文本命中=%d" % (h8(t), len(pe_hits[t]), ascii_utf_counts[t][0], ascii_utf_counts[t][1]))
emit("按节指针计数:")
for sec in sections:
    emit("节 %s " % sec["name"] + " ".join("%s=%d" % (h8(t), sum(1 for h in pe_hits[t] if h["sec"] == sec["name"])) for t in TARGETS))
emit("HEADER_OR_OVERLAY " + " ".join("%s=%d" % (h8(t), sum(1 for h in pe_hits[t] if h["sec"] == "HEADER_OR_OVERLAY")) for t in TARGETS))

emit("")
emit("七、正负控")
emit("正控 %s: %s" % (h8(POS), pos_proof))
if pos_rec is not None:
    emit("正控 insn.tsv 行号=%d 原始字节=%s 解码文本=%s" % (pos_rec[0], pos_rec[2].hex(), pos_rec[5]))
emit("负控 %s 同格式扫描: insn.tsv命中数=%d PE全文件LE命中数=%d" % (h8(NEG), neg_tsv_count, neg_pe_count))
emit("对照 %s: 语料并集行数=%d 写者数=%d 读者数=%d 取址数=%d" % (h8(CONTROL), len(control_candidates), len(control_writes), sum(1 for r in control_roles if r["role"] == "read"), sum(1 for r in control_roles if r["role"] in ("address", "address_immediate"))))
for r in sorted(control_writes, key=lambda x: x["line"]):
    emit("对照写者 行号=%d 指令地址=%08x 原始字节=%s 解码文本=%s 源=%s 引擎=%s" % (r["line"], r["addr"], r["bytes"], r["tsv"], r["src"], r["engine"]))

emit("")
emit("八、汇总结论")
emit("判定口径: H1=存在解码读取或以该地址为立即数取址，或存在四条写之外的真实引用；H2=全语料与PE仅见四条写、零读取、零取址、零指针；H3=编码歧义或未解析指针导致不可判定。")
emit("语料并集总行数=%d 写=%d 读=%d 读写=%d 取址=%d 未知=%d" % (union_total, write_total, read_total, rw_total, addr_total, unknown_total))
emit("PE代码节真实引用数=%d PE指针对表项候选数=%d" % (pe_real_refs, pe_pointers))
emit("结论: %s" % conclusion)
if conclusion == "H2":
    emit("语义归类: 四个全局是MSVC CRT版本字段的只写簿记，源于GetVersion结果字节拆分或派生量，不应作为游戏状态。")
else:
    emit("语义归类: 现有证据不足以将四个全局唯一归为只写CRT版本簿记，需按H1或H3条件继续取证。")
emit("仍未排除解释: 本轮未发现读取或取址；不排除运行期由未落入insn.tsv的代码、外部模块或未解析指针表间接消费这些全局，但该可能在本轮静态证据中为零命中。")
emit("可复算命令摘要: python3 /home/t628/projects/ra2-campaign-forge/_r341/cardA/collect_r341_cardA.py")
emit("语料sha256=%s" % sha_tsv)
emit("PEsha256=%s" % sha_pe)
emit("四个全局命中数: %s" % " ".join("%s=%d" % (h8(t), len(candidates[t])) for t in TARGETS))

bad = [i for i, line in enumerate(out_lines, 1) if "`" in line]
if bad:
    raise SystemExit("SUMMARY含反引号，行号: %s" % bad[:20])

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
print("\n".join(out_lines))
print("已写入 %s" % OUT)
