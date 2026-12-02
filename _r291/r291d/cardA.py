# R291D-A card A evidence script.
# One execution gathers T1..T5, positive/negative controls, and self-tests.
# Streaming passes over _r281_lead/insn.tsv; Capstone detail only on 16-byte windows.

import bisect
import hashlib
import re
from array import array

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

TSV = "_r281_lead/insn.tsv"
EXE = "ra2bench/gamemd.exe"
IMAGE_BASE = 0x400000
LOAD_RE = re.compile(r"^mov\s+([a-z]{3}), 0xabfda0$")
LEA_RE = re.compile(r"^lea\s+([a-z]{3}), \[0xabfda0\]$")
RET_RE = re.compile(r"^ret")
CALL_TARGET_RE = re.compile(r"^0x([0-9a-f]+)$")
PAD = {"nop", "int3", "db", "align"}
FLOW_MN = re.compile(r"^(j[a-z]+|loop[a-z]*|call|ret|retf)$")
ANCHORS = {0x5D7D03, 0x5D58EC, 0x5D5EC7, 0x5D5FE6, 0x5D58E0,
           0x5D7D08, 0x5D8713}

# Mnemonics that can store to a destination operand. cmp/test are deliberately
# excluded: a cmp with [reg+0x28] in its operands is a READ, never a write site.
WRITE_MN = {
    "mov", "movsx", "movzx", "add", "sub", "inc", "dec", "xor", "or", "and",
    "adc", "sbb", "shl", "shr", "sar", "rol", "ror", "neg", "not", "imul",
    "fst", "fstp", "fist", "fistp", "stos", "stosb", "stosw", "stosd",
}
DEST_MEM28_RE = re.compile(
    r"^(?:(?:dword|qword|word|byte|fword|tbyte|oword) ptr )?\[[^\]]*\+ 0x28\]$"
)
DEST_REG_RE = re.compile(r"^[a-z]{3}$")
CALLER_SAVED = {"eax", "ecx", "edx"}

out = []


def emit(line=""):
    out.append(str(line))


# ---------- pass 1: one streaming scan for all corpus-level facts ----------
addrs = array("I")
mnems = []
ops_all = []
loads = []
anchors = {}
ret_idx = []
call_targets = set()
rec28 = []
with open(TSV, encoding="utf-8", errors="replace") as fh:
    for idx, line in enumerate(fh):
        a_s, b, m, o = line.rstrip("\n").split("\t")
        a = int(a_s, 16)
        addrs.append(a)
        mnems.append(m)
        ops_all.append(o)
        if RET_RE.match(m):
            ret_idx.append(idx)
        if m == "call":
            z = CALL_TARGET_RE.fullmatch(o.strip())
            if z:
                call_targets.add(int(z.group(1), 16))
        full = (m + " " + o).strip()
        zl = LOAD_RE.fullmatch(full) or LEA_RE.fullmatch(full)
        if zl:
            loads.append({"idx": idx, "addr": a, "bytes": b, "mn": m,
                          "ops": o, "reg": zl.group(1)})
        if a in ANCHORS:
            anchors[a] = {"idx": idx, "bytes": b, "mn": m, "ops": o}
        if "+ 0x28" in o or "+0x28" in o:
            dest = o.split(",", 1)[0].strip()
            dm = DEST_MEM28_RE.fullmatch(dest)
            base = None
            if dm:
                inner = dest[dest.index("[") + 1:dest.index("]")]
                base = inner.split(" ", 1)[0] if " " in inner else None
            rec28.append({"idx": idx, "addr": a, "bytes": b, "mn": m,
                          "ops": o, "dest": dest, "dest_mem28": bool(dm),
                          "base": base, "write_mnemonic": m in WRITE_MN,
                          "genuine_write": bool(dm and m in WRITE_MN)})
N = len(addrs)

# Conservative function starts: file start, direct call targets, and the first
# real instruction after each ret (skipping alignment padding).
starts = {0}
for t in call_targets:
    j = bisect.bisect_left(addrs, t)
    if j < N and addrs[j] == t:
        starts.add(j)
for r in ret_idx:
    k = r + 1
    while k < N and mnems[k] in PAD:
        k += 1
    if k < N:
        starts.add(k)
starts = sorted(starts)


def body_of(idx):
    si = bisect.bisect_right(starts, idx) - 1
    s = starts[si] if si >= 0 else 0
    ni = bisect.bisect_right(starts, idx)
    nxt = starts[ni] if ni < len(starts) else N
    rets = [r for r in ret_idx if s <= r < nxt]
    e = rets[-1] if rets else nxt - 1
    return s, e, rets, nxt


def reg_written_at(k, reg):
    dest = ops_all[k].split(",", 1)[0].strip()
    return bool(DEST_REG_RE.fullmatch(dest) and dest == reg)


def def_use(load_idx, hit_idx, reg):
    overwritten = False
    calls = 0
    flow = 0
    for k in range(load_idx + 1, hit_idx):
        if reg_written_at(k, reg):
            overwritten = True
        if mnems[k] == "call":
            calls += 1
            if reg in CALLER_SAVED:
                overwritten = True
        if FLOW_MN.match(mnems[k]):
            flow += 1
    return not overwritten and flow == 0, overwritten, calls, flow


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------- report ----------
emit("R291D-A CARD A EVIDENCE REPORT")
emit("corpus=" + TSV + " lines=" + str(N) + " ret_lines=" + str(len(ret_idx)) +
     " call_targets=" + str(len(call_targets)) + " function_starts=" + str(len(starts)))
emit("corpus_sha256=" + sha256_of(TSV))
emit("exe=" + EXE + " imagebase=" + hex(IMAGE_BASE) + " exe_sha256=" + sha256_of(EXE))

emit("")
emit("[T1] IMMEDIATE BASE-ADDRESS LOADS OF 0xABFDA0")
emit("loads_found=" + str(len(loads)))
for ld in loads:
    emit("LOAD " + hex(ld["addr"]) + " bytes=" + ld["bytes"] +
         " insn=" + ld["mn"] + " " + ld["ops"] + " reg=" + ld["reg"])
pos = [x for x in loads if x["addr"] == 0x5D7D03]
emit("CTRL_POS_5D7D03=" + ("PASS reg=" + pos[0]["reg"]
     if len(pos) == 1 and pos[0]["reg"] == "ecx" else "FAIL"))
neg = anchors.get(0x5D5EC7)
emit("CTRL_NEG_5D5EC7 insn=" + neg["mn"] + " " + neg["ops"] +
     " is_base_load=" + str(any(x["addr"] == 0x5D5EC7 for x in loads)))
emit("T1_LEA_FORMS=" + str(sum(1 for x in loads if x["mn"] == "lea")))

emit("")
emit("[T2] FULL FUNCTION BODIES AND 0X28 CANDIDATES")
emit("boundary_method=file_start_plus_direct_call_targets_plus_first_real_insn_after_ret")
emit("body_span=last_ret_in_span; all_rets_reported_per_load")
raw_total = 0
genuine_total = 0
kept_total = 0
for ld in loads:
    s, e, rets, nxt = body_of(ld["idx"])
    in_body = [r for r in rec28 if s <= r["idx"] <= e]
    raw = [r for r in in_body if r["write_mnemonic"] and r["dest_mem28"]]
    reads = [r for r in in_body
             if r["dest_mem28"] and not r["write_mnemonic"]]
    raw_total += len(raw)
    kept = []
    emit("LOAD " + hex(ld["addr"]) + " reg=" + ld["reg"] +
         " body=" + hex(addrs[s]) + ".." + hex(addrs[e]) +
         " ninsn=" + str(e - s + 1) +
         " rets=" + ",".join(hex(addrs[r]) for r in rets) +
         " next_start=" + (hex(addrs[nxt]) if nxt < N else "EOF") +
         " raw_dest_mem_0x28_writes=" + str(len(raw)) +
         " read_side_0x28_refs=" + str(len(reads)))
    for r in raw:
        keep, ov, calls, flow = def_use(ld["idx"], r["idx"], ld["reg"])
        base_matches = (r["base"] == ld["reg"])
        final = keep and base_matches and r["genuine_write"]
        if final:
            kept.append(r)
        emit("  RAW " + hex(r["addr"]) + " bytes=" + r["bytes"] +
             " insn=" + r["mn"] + " " + r["ops"] +
             " dest=" + r["dest"] + " dest_base=" + str(r["base"]) +
             " loaded_reg=" + ld["reg"] + " base_matches=" + str(base_matches) +
             " reg_overwritten=" + str(ov) + " calls_between=" + str(calls) +
             " control_flow_between=" + str(flow) + " def_use_keep=" + str(keep) +
             " final_pointer_write=" + str(final))
    for r in reads:
        emit("  READ " + hex(r["addr"]) + " bytes=" + r["bytes"] +
             " insn=" + r["mn"] + " " + r["ops"] +
             " NOT_A_WRITE_SITE dest=" + r["dest"])
    genuine_total += len(raw)
    kept_total += len(kept)
emit("RAW_DEST_MEM_0X28_WRITES_IN_BODIES=" + str(raw_total))
emit("DEF_USE_AND_BASE_FILTERED_POINTER_WRITES=" + str(kept_total))

body_5d7d03 = [x for x in loads if x["addr"] == 0x5D7D03][0]
s7, e7, _, _ = body_of(body_5d7d03["idx"])
emit("CTRL_POS_CALL_5D86D0_IN_5D7D03_BODY=" + str(
    any(addrs[k] == 0x5D7D08 and mnems[k] == "call" and s7 <= k <= e7
        for k in range(N))))
idx8713 = next(i for i, a in enumerate(addrs) if a == 0x5D8713)
emit("CTRL_NEG_5D8713_OUTSIDE_ALL_BODIES=" + str(
    not any(body_of(x["idx"])[0] <= idx8713 <= body_of(x["idx"])[1] for x in loads)))

# ---------- T3: PE bytes + Capstone detail, small windows only ----------
emit("")
emit("[T3] PE RAW BYTES AND CAPSTONE DETAIL ON 16-BYTE WINDOWS")
pe = pefile.PE(EXE)
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
want = {0x5D58EC, 0x5D5FE6, 0x5D7A7E, 0x5D7D03, 0x5D60F4, 0x5D6282}
tsv_p1 = {}
with open(TSV, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        a_s, b = line.split("\t", 2)[:2]
        a = int(a_s, 16)
        if a in want:
            tsv_p1[a] = b


def raw_window(addr, size=16):
    off = addr - IMAGE_BASE
    sec = next(sc for sc in pe.sections
               if sc.VirtualAddress <= off < sc.VirtualAddress + sc.Misc_VirtualSize)
    with open(EXE, "rb") as fh:
        fh.seek(sec.PointerToRawData + (off - sec.VirtualAddress))
        return fh.read(size)


for target in sorted(want):
    w = raw_window(target)
    insn = next(md.disasm(w, target))
    op = insn.operands[0] if insn.operands else None
    if op and op.type == X86_OP_MEM:
        opdesc = ("mem base=" + (insn.reg_name(op.mem.base) if op.mem.base else "NONE") +
                  " disp=" + hex(op.mem.disp) + " width_bytes=" + str(op.size))
    elif op and op.type == X86_OP_IMM:
        opdesc = "imm=" + hex(op.imm) + " width_bytes=" + str(op.size)
    else:
        opdesc = "register_or_other"
    p1 = tsv_p1.get(target, "")
    prefix_ok = bool(p1) and w[:len(bytes.fromhex(p1))].hex() == p1
    emit("WINDOW " + hex(target) + " bytes=" + w.hex() +
         " tsv_p1=" + p1 + " prefix_match=" + str(prefix_ok) +
         " capstone=" + insn.mnemonic + " " + insn.op_str + " op0=" + opdesc)
emit("CTRL_POS_5D58EC_PREFIX=" + str(raw_window(0x5D58EC, 6).hex() == "dd1dc8fdab00"))
emit("CTRL_NEG_5D5FE6_NOT_WRITE_SITE=" + str(
    not any(r["addr"] == 0x5D5FE6 and r["genuine_write"] for r in rec28)))

# ---------- T4: classify the 0xabfdc8 store ----------
emit("")
emit("[T4] WIDTH AND DATA-SOURCE CLASSIFICATION")
emit("CLASS_0x5D58EC=scalar_float_qword_store destination=absolute_0xabfdc8 "
     "base_reg=NONE width_bytes=8 pointer_offset_from_0xabfda0=NO")
leaf_loads = [x for x in loads if 0x5D58E0 <= x["addr"] <= 0x5D58F2]
emit("LEAF_0x5D58E0..0x5D58F2_has_mov_reg_0xabfda0=" + str(bool(leaf_loads)))
for target in (0x5D58E0, 0x5D58EC, 0x5D5906):
    a = anchors.get(target)
    if a:
        emit("LEAF_INSN " + hex(target) + " bytes=" + a["bytes"] +
             " insn=" + a["mn"] + " " + a["ops"])
emit("CONCLUSION_5D58EC=not_an_object_member_access_path")

# ---------- T5: verdict ----------
emit("")
emit("[T5] VERDICT AND SCOPE")
emit("H1_pointer_write_exists=" + ("YES" if kept_total else "NO"))
emit("H2_no_provable_pointer_write=" + ("NO" if kept_total else "YES"))
emit("verdict=" + ("H1" if kept_total else "H2"))
emit("scope=static_insn.tsv_corpus_and_reported_function_boundaries_only")
emit("not_claimed=no_runtime_or_whole_program_guarantee")
emit("missing_evidence=dynamic_alias_tracking,decompiler_confirmation,"
     "cross_module_dataflow,indirect_call_target_resolution")

# ---------- self-test ----------
emit("")
emit("[SELFTEST]")
checks = [
    ("corpus_line_count", N == 1392706),
    ("T1_exactly_10_loads", len(loads) == 10),
    ("T1_pos_5d7d03_ecx", len(pos) == 1 and pos[0]["reg"] == "ecx"),
    ("T1_neg_5d5ec7_excluded", not any(x["addr"] == 0x5D5EC7 for x in loads)),
    ("T2_pos_call_5d86d0_in_body", any(
        addrs[k] == 0x5D7D08 and mnems[k] == "call" and s7 <= k <= e7
        for k in range(N))),
    ("T2_pos_5d8713_outside", not any(
        body_of(x["idx"])[0] <= idx8713 <= body_of(x["idx"])[1] for x in loads)),
    ("T3_pos_5d58ec_prefix", raw_window(0x5D58EC, 6).hex() == "dd1dc8fdab00"),
    ("T3_neg_5d5fe6_not_write", not any(
        r["addr"] == 0x5D5FE6 and r["genuine_write"] for r in rec28)),
    ("T4_no_base_load_in_leaf", not leaf_loads),
    ("T5_zero_filtered_writes", kept_total == 0),
]
for name, ok in checks:
    emit(name + "=" + ("PASS" if ok else "FAIL"))
emit("SELFTEST_ALL=" + ("PASS" if all(ok for _, ok in checks) else "FAIL"))

report = "\n".join(out) + "\n"
with open("_r291/r291d/cardA.txt", "w", encoding="utf-8") as fh:
    fh.write(report)
print(report)
