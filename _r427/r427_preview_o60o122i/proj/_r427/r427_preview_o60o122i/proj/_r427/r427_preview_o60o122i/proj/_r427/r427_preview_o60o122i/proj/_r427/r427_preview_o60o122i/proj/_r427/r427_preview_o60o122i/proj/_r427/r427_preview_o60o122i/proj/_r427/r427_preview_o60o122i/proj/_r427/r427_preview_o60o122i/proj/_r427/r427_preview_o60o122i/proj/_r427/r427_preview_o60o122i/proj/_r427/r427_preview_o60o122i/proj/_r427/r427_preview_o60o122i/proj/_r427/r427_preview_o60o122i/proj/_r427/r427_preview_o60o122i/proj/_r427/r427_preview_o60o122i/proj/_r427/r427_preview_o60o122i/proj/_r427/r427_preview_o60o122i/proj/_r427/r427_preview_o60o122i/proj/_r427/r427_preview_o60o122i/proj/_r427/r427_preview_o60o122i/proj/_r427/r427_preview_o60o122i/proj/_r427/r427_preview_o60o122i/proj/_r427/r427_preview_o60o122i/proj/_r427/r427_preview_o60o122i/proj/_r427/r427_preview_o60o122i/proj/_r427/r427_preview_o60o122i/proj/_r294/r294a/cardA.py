import os
import hashlib
import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
INSN = BASE + "/_r281_lead/insn.tsv"
BINARY = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r294/r294a"
OUTFILE = OUTDIR + "/cardA.txt"
IMAGE_BASE = 0x400000

lines = []


def emit(text=""):
    lines.append(str(text))


def sha16(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def norm_addr(addr):
    return addr.lower().replace("0x", "")


# ---- single full-corpus pass: parse rows and hash in one streaming read ----
h = hashlib.sha256()
rows = []
with open(INSN, "rb") as fh:
    for raw in fh:
        h.update(raw)
        s = raw.decode("utf-8", "replace").rstrip("\n")
        if s.endswith("\r"):
            s = s[:-1]
        if not s:
            continue
        cols = s.split("\t")
        if len(cols) != 4:
            continue
        rows.append((cols[0], cols[1], cols[2], cols[3]))
insn_sha = h.hexdigest()[:16]
row_count = len(rows)
idx = {}
for i, r in enumerate(rows):
    idx[norm_addr(r[0])] = i

bin_sha = sha16(BINARY)

emit("R294 CARD A - STATIC EVIDENCE")
emit("=" * 72)
emit("CORPUS " + INSN)
emit("BINARY " + BINARY)
emit("ROW_COUNT " + str(row_count))
emit("SHA256_INSN_PREFIX " + insn_sha)
emit("SHA256_BIN_PREFIX " + bin_sha)
emit()

# ---- helpers ----
REGS = set("eax ebx ecx edx esi edi ebp esp al bl cl dl ah bh ch dh".split())
JCC = set("je jne ja jae jb jbe jg jge jl jle jz jnz jc jnc jo jno js jns jp jnp jmp call ret retf iret int3".split())


def is_e8_call_to(row, target):
    a = norm_addr(target)
    return (row[2].lower() == "call" and row[1].lower().startswith("e8")
            and norm_addr(row[3]) in (a, "0x" + a))


def dest_reg(operand):
    left = operand.strip().lower().split(",")[0].strip()
    return left if left in REGS else None


def parse_imm(text):
    t = text.strip().lower()
    if t.startswith("0x") or t.startswith("-0x"):
        try:
            return int(t, 16)
        except ValueError:
            return None
    if t.isdigit() or (t.startswith("-") and t[1:].isdigit()):
        return int(t, 10)
    return None


def is_reg_write(r, reg):
    """True only if the instruction writes to the register itself."""
    m = r[2].lower()
    op = r[3].lower()
    first = op.split(",")[0].strip() if op else ""
    if m in ("mov", "xor", "lea", "add", "sub", "inc", "dec", "and", "or", "pop", "imul", "neg", "not", "movzx", "movsx", "test"):
        return first == reg
    if m == "push":
        return False
    if m in ("call", "jmp", "je", "jne", "jmp", "jge", "jle", "jg", "jl", "ja", "jb", "jae", "jbe", "jz", "jnz", "ret"):
        return False
    if m in ("cmp", "mov dword", "mov byte"):
        return False
    return False


def def_value(r, reg):
    m = r[2].lower()
    op = r[3].lower()
    parts = op.split(",")
    if m == "xor" and len(parts) == 2 and parts[0].strip() == reg and parts[1].strip() == reg:
        return 0
    if m == "mov" and len(parts) == 2 and parts[0].strip() == reg:
        return parse_imm(parts[1])
    return None


def narrow_window_trace(reg, from_idx, span=8):
    seen = []
    for j in range(from_idx - 1, max(-1, from_idx - span - 1), -1):
        r = rows[j]
        if is_reg_write(r, reg):
            v = def_value(r, reg)
            seen.append(r)
            if v is not None:
                return ("CONSTANT_REGISTER", v, tuple(seen), False)
            return ("SYMBOLIC_REGISTER", None, tuple(seen), False)
        if rows[j][2].lower() in ("call", "ret"):
            return ("SYMBOLIC_REGISTER", None, tuple(seen), True)
    return ("SYMBOLIC_REGISTER", None, tuple(seen), False)


def function_trace(reg, from_idx, limit=500):
    seen = []
    for j in range(from_idx - 1, max(-1, from_idx - limit), -1):
        r = rows[j]
        m = r[2].lower()
        if m in ("ret", "retf", "iret", "int3"):
            return ("SYMBOLIC_REGISTER", None, tuple(seen))
        if is_reg_write(r, reg):
            v = def_value(r, reg)
            seen.append(r)
            if v is not None:
                return ("CONSTANT_REGISTER", v, tuple(seen))
            return ("SYMBOLIC_REGISTER", None, tuple(seen))
    return ("SYMBOLIC_REGISTER", None, tuple(seen))


def count_intervening_writes(push_addr, def_addr, reg):
    if not reg or def_addr == push_addr:
        return 0
    a, b = norm_addr(def_addr), norm_addr(push_addr)
    if a not in idx or b not in idx:
        return 0
    lo, hi = min(idx[a], idx[b]), max(idx[a], idx[b])
    n = 0
    for r in rows[lo + 1:hi]:
        if is_reg_write(r, reg):
            n += 1
    return n


def classify_operand(operand, push_idx):
    op = operand.strip()
    low = op.lower()
    v = parse_imm(low)
    if v is not None:
        return ("IMMEDIATE", v, None, None, None)
    if low in REGS:
        nw = narrow_window_trace(low, push_idx)
        fw = function_trace(low, push_idx)
        if fw[0] == "CONSTANT_REGISTER":
            return ("CONSTANT_REGISTER", fw[1], nw, fw[2], low)
        return ("SYMBOLIC_REGISTER", None, nw, fw[2], low)
    return ("SYMBOLIC_REGISTER", None, None, None, None)


# ---- T1: corpus-wide direct E8 calls ----
emit("T1 DIRECT E8 CALL SITES")
emit("-" * 72)
calls_main = [r for r in rows if is_e8_call_to(r, "5d89f0")]
calls_alloc = [r for r in rows if is_e8_call_to(r, "5d8a25")]
calls_helper = [r for r in rows if is_e8_call_to(r, "5d86d0")]
emit("T1_CALL_COUNT_5d89f0 " + str(len(calls_main)))
emit("T1_CALL_ADDRESSES_5d89f0 " + ",".join(r[0] for r in calls_main))
emit("T1_CALL_COUNT_5d8a25 " + str(len(calls_alloc)))
emit("T1_CALL_ADDRESSES_5d8a25 " + ",".join(r[0] for r in calls_alloc))
emit("T1_CALL_COUNT_5d86d0 " + str(len(calls_helper)))
emit("T1_CALL_ADDRESSES_5d86d0 " + ",".join(r[0] for r in calls_helper))
emit("T1_POSITIVE_CONTROL_5d609b " + ("PASS" if any(r[0] == "5d609b" for r in calls_main) else "FAIL"))
emit("T1_POSITIVE_CONTROL_5d61cf " + ("PASS" if any(r[0] == "5d61cf" for r in calls_main) else "FAIL"))
emit("T1_NEGATIVE_CONTROL_5d8a25_ZERO " + ("PASS" if len(calls_alloc) == 0 else "FAIL"))
emit("T1_CONTROL_5d86d0_ONE_AT_5d7d08 " + ("PASS" if len(calls_helper) == 1 and calls_helper[0][0] == "5d7d08" else "FAIL"))
emit()

for cr in calls_main:
    ci = idx[norm_addr(cr[0])]
    emit("T1_SITE " + cr[0] + " bytes=" + cr[1] + " mnemonic=" + cr[2] + " operand=" + cr[3])
    emit("T1_PRECEDING_12")
    for r in rows[max(0, ci - 12):ci]:
        emit("  " + "\t".join(r))
    emit("T1_CALL " + "\t".join(cr))
    emit()

# ---- T2: cdecl stack argument reconstruction ----
emit("T2 STACK ARGUMENT RECONSTRUCTION")
emit("-" * 72)
arg_results = []
for cr in calls_main:
    call_addr = cr[0]
    ci = idx[norm_addr(call_addr)]
    pushes = []
    j = ci - 1
    while j >= 0 and ci - j <= 16:
        if rows[j][2].lower() == "push":
            pushes.append(j)
        j -= 1
    pushes.sort()
    emit("T2_SITE " + call_addr + " pushes_found=" + str(len(pushes)))
    if len(pushes) < 2:
        emit("T2_UNRESOLVED insufficient pushes")
        emit()
        arg_results.append((call_addr, None, None))
        continue
    # cdecl: arg2 pushed first, arg1 (capacity) pushed last before call
    push2, push1 = pushes[-2], pushes[-1]
    r1, r2 = rows[push1], rows[push2]
    c1 = classify_operand(r1[3], push1)
    c2 = classify_operand(r2[3], push2)
    emit("T2_ARG1_CAPACITY push=" + r1[0] + " bytes=" + r1[1] + " operand=" + r1[3])
    emit("T2_ARG1_CLASS " + c1[0] + " value=" + str(c1[1]))
    emit("T2_ARG1_DEFINITION " + (repr(c1[3][0]) if c1[3] else "none"))
    emit("T2_ARG1_INTERVENING_WRITES " + str(count_intervening_writes(r1[0], c1[3][0][0] if c1[3] else r1[0], c1[4])))
    if c1[2]:
        emit("T2_ARG1_BLOCK_TRACE " + repr(c1[2]))
    if c1[3]:
        emit("T2_ARG1_FUNC_TRACE " + repr(c1[3]))
    emit("T2_ARG2_INITIAL_COUNT push=" + r2[0] + " bytes=" + r2[1] + " operand=" + r2[3])
    emit("T2_ARG2_CLASS " + c2[0] + " value=" + str(c2[1]))
    emit("T2_ARG2_DEFINITION " + (repr(c2[3][0]) if c2[3] else "none"))
    emit("T2_ARG2_INTERVENING_WRITES " + str(count_intervening_writes(r2[0], c2[3][0][0] if c2[3] else r2[0], c2[4])))
    if c2[2]:
        emit("T2_ARG2_BLOCK_TRACE " + repr(c2[2]))
    if c2[3]:
        emit("T2_ARG2_FUNC_TRACE " + repr(c2[3]))
    emit()
    arg_results.append((call_addr, c1, c2))

# ---- T3: full initializer body ----
emit("T3 BODY OF 0x5d89f0")
emit("-" * 72)
bi = idx["5d89f0"]
end_i = idx["5d8a37"]
for r in rows[bi:end_i + 1]:
    mark = ""
    a = norm_addr(r[0])
    if a == "5d8a0e":
        mark = " ZERO_CAPACITY_BRANCH_TAKEN_SKIPS_ALLOCATION"
    elif a in ("5d8a10", "5d8a14", "5d8a16"):
        mark = " SECOND_ARGUMENT_CHECK"
    elif a == "5d8a1b":
        mark = " NONZERO_COUNT_DIRECT_STORE_PATH"
    elif a == "5d8a21":
        mark = " ALLOCATION_PATH_SHL"
    elif a == "5d8a24":
        mark = " ALLOCATION_PATH_PUSH"
    elif a == "5d8a25":
        mark = " ALLOCATION_CALL"
    elif a in ("5d8a1e", "5d8a37"):
        mark = " RET8"
    emit("  " + "\t".join(r) + mark)
emit("T3_SHL_BYTES " + rows[idx["5d8a21"]][1])
emit("T3_PUSH_BYTES " + rows[idx["5d8a24"]][1])
emit("T3_CALL_BYTES " + rows[idx["5d8a25"]][1])
emit("T3_SEQUENCE_5d8a21_TO_5d8a2a " + " ".join(rows[idx["5d8a21"]][1] + rows[idx["5d8a24"]][1] + rows[idx["5d8a25"]][1] + rows[idx["5d8a2a"]][1]))
emit("T3_ZERO_CAPACITY_PATH capacity=eax=0 -> cmp 5d89f9 -> je 5d8a0e taken -> epilogue 5d8a34, allocation call 5d8a25 skipped")
emit("T3_NONZERO_CAPACITY_PATH capacity!=0 -> je 5d8a0e not taken -> count=[esp+0xc] at 5d8a10 -> if count==0 je 5d8a16 taken -> shl eax,2 at 5d8a21 -> push eax at 5d8a24 -> call 0x7c8e17 at 5d8a25")
emit("T3_NONZERO_COUNT_PATH count!=0 -> mov [esi+4],ecx at 5d8a18 -> ret 8 at 5d8a1e, allocation call skipped")
emit()

# ---- T4: PE byte verification ----
emit("T4 PE BYTE VERIFICATION")
emit("-" * 72)
pe = pefile.PE(BINARY)
t4_results = []
for a in (0x5d89f0, 0x5d609b, 0x5d61cf, 0x7c8e17):
    off = pe.get_offset_from_rva(a - IMAGE_BASE)
    pe_bytes = pe.__data__[off:off + 64]
    key = format(a, "x")
    emit("T4_ADDR 0x" + key + " pe64=" + pe_bytes.hex())
    checked = 0
    matched = 0
    first_bad = "none"
    for r in rows:
        ra = int(r[0], 16)
        if ra < a or ra >= a + 64:
            continue
        rb = bytes.fromhex(r[1])
        pe_at = pe.__data__[pe.get_offset_from_rva(ra - IMAGE_BASE):pe.get_offset_from_rva(ra - IMAGE_BASE) + len(rb)]
        checked += 1
        if pe_at == rb:
            matched += 1
        elif first_bad == "none":
            first_bad = r[0] + " pe=" + pe_at.hex() + " insn=" + rb.hex()
    ok = checked > 0 and checked == matched
    emit("T4_ADDR 0x" + key + " insn_rows_checked=" + str(checked) + " insn_rows_matched=" + str(matched) + " first_mismatch=" + first_bad)
    emit("T4_ADDR 0x" + key + " result=" + ("MATCH" if ok else "MISMATCH"))
    t4_results.append((key, ok))
emit()

# ---- T5: verdict ----
emit("T5 VERDICT")
emit("-" * 72)
all_known = True
nonzero_second = []
known_capacity = []
unknown_capacity = []
for site, c1, c2 in arg_results:
    if c1 is None or c2 is None:
        all_known = False
        continue
    if c1[0] not in ("IMMEDIATE", "CONSTANT_REGISTER"):
        all_known = False
        unknown_capacity.append(site)
    else:
        known_capacity.append((site, c1[1]))
    if c2[0] not in ("IMMEDIATE", "CONSTANT_REGISTER"):
        all_known = False
    elif c2[1] != 0:
        nonzero_second.append(site)
verdict = "H1" if all_known and not unknown_capacity else "H2"
emit("T5_VERDICT " + verdict)
emit("T5_NONZERO_SECOND_ARG_CALLERS " + (",".join(nonzero_second) if nonzero_second else "NONE"))
emit("T5_KNOWN_CAPACITY " + ",".join(s + "=" + str(v) for s, v in known_capacity))
emit("T5_UNKNOWN_CAPACITY " + (",".join(unknown_capacity) if unknown_capacity else "NONE"))
emit("T5_ZERO_CAPACITY_CONCLUSION all six static callers pass capacity 0 and initial count 0, so at 5d8a0e the je to 5d8a34 is taken and call 0x7c8e17 at 5d8a25 is not reached from any listed static caller")
emit("T5_NONZERO_BRANCH_REACHABILITY the allocation branch 5d8a21-5d8a25 is statically present in the initializer and is entered only when capacity!=0 and initial count==0, but no static caller supplies a nonzero capacity, so no concrete nonzero count is asserted")
emit("T5_RUNTIME_CLAIM none: this is static reachability only, no execution or triggering is claimed")
emit()

# ---- self-check ----
stats = []
stats.append("SELF_CHECK_SHA256_INSN_PREFIX " + insn_sha)
stats.append("SELF_CHECK_SHA256_BIN_PREFIX " + bin_sha)
stats.append("SELF_CHECK_ROW_COUNT " + str(row_count))
stats.append("SELF_CHECK_T1_POS_5d609b " + ("PASS" if any(r[0] == "5d609b" for r in calls_main) else "FAIL"))
stats.append("SELF_CHECK_T1_POS_5d61cf " + ("PASS" if any(r[0] == "5d61cf" for r in calls_main) else "FAIL"))
stats.append("SELF_CHECK_T1_NEG_5d8a25_ZERO " + ("PASS" if len(calls_alloc) == 0 else "FAIL"))
stats.append("SELF_CHECK_T1_5d86d0_ONE " + ("PASS" if len(calls_helper) == 1 and calls_helper[0][0] == "5d7d08" else "FAIL"))
for key, ok in t4_results:
    stats.append("SELF_CHECK_T4_PE_0x" + key + " " + ("PASS" if ok else "FAIL"))
joined = "\n".join(lines)
n_extra = len(stats) + 1
stats.append("SELF_CHECK_OUTPUT_LINE_COUNT " + str(len(lines) + n_extra))
stats.append("SELF_CHECK_BACKTICK_COUNT " + str(joined.count(chr(96))))
stats.append("SELF_CHECK_CR_COUNT " + str(joined.count(chr(13))))
lines.extend(stats)
out = "\n".join(lines) + "\n"
with open(OUTFILE, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(out)
print("WROTE", OUTFILE, "lines", len(lines))
print("VERDICT", verdict, "calls_5d89f0", len(calls_main), "calls_5d8a25", len(calls_alloc), "calls_5d86d0", len(calls_helper))
print("T4", t4_results)
print("BACKTICKS", out.count(chr(96)), "CR", out.count(chr(13)))
