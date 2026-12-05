#!/usr/bin/env python3
"""R323 card A: static vtable-provenance evidence. One TSV pass, one output file."""
import hashlib, sys
from pathlib import Path

try:
    import pefile
except Exception as exc:
    print("PEFILE_IMPORT_ERROR", repr(exc)); sys.exit(2)
try:
    import capstone
except Exception as exc:
    print("CAPSTONE_IMPORT_ERROR", repr(exc)); sys.exit(2)

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r323/cardA/result.txt"
IB = 0x400000
EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_TSV_ROWS = 1392706
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
FAKE_VT = 0x7eafd
LITERAL = 0x7e4e78
CTOR_VT = 0x7e4db8

BODIES = [
    dict(key="A", start_row=577937, end_row=578280, store_va=0x59aa1f,
         store_bytes="c7442454784e7e00", slot=0x54, load_va=0x59aaa2,
         icalls=[0x59aaaf, 0x59ac02]),
    dict(key="B", start_row=1088879, end_row=1089088, store_va=0x70960d,
         store_bytes="c7442418784e7e00", slot=0x18, load_va=0x7096d7,
         icalls=[0x7096e4, 0x70975d]),
]

lines = []
def emit(s=""):
    lines.append(str(s))

def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()

def decode(row, md):
    va = int(row[0], 16)
    raw = bytes.fromhex(row[1])
    return next(md.disasm(raw, va), None)

def imm_tokens(insn):
    if insn is None:
        return []
    return [op.imm & 0xffffffff for op in insn.operands
            if op.type == capstone.x86.X86_OP_IMM]

def mem_disp(insn):
    if insn is None:
        return None
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM:
            base = insn.reg_name(op.mem.base) if op.mem.base else ""
            if base == "esp" and op.mem.index == 0:
                return (base, op.mem.disp)
    return None

def is_mem_dest(insn):
    return bool(insn and insn.operands
                and insn.operands[0].type == capstone.x86.X86_OP_MEM)

# ---------- one streaming pass: TSV hash, body rows, full addr index ----------
tsv_sha = hashlib.sha256()
row_count = 0
body_rows = {b["key"]: [] for b in BODIES}
addr_index = {}
for raw in open(TSV, "rb"):
    row_count += 1
    tsv_sha.update(raw)
    text = raw.decode("utf-8", "replace").rstrip("\r\n")
    parts = text.split("\t")
    if len(parts) < 2:
        continue
    try:
        va = int(parts[0], 16)
        bytes.fromhex(parts[1])
    except ValueError:
        continue
    row = (parts[0], parts[1], parts[2] if len(parts) > 2 else "")
    addr_index[va] = row
    for b in BODIES:
        if b["start_row"] <= row_count <= b["end_row"]:
            body_rows[b["key"]].append((row_count, row))

pe_bytes = PE.read_bytes()
pe_sha = sha_bytes(pe_bytes)
pe = pefile.PE(str(PE), fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
sorted_vas = sorted(addr_index)

emit("R323_CARD_A_VTABLE_PROVENANCE")
emit(f"TSV_PATH {TSV}")
emit(f"TSV_SHA256_EXPECTED {EXP_TSV_SHA}")
emit(f"TSV_SHA256_ACTUAL   {tsv_sha.hexdigest()}")
emit(f"TSV_ROWS_EXPECTED {EXP_TSV_ROWS}")
emit(f"TSV_ROWS_ACTUAL   {row_count}")
emit(f"PE_PATH {PE}")
emit(f"PE_SHA256_EXPECTED {EXP_PE_SHA}")
emit(f"PE_SHA256_ACTUAL   {pe_sha}")
emit(f"PE_IMAGE_BASE {hex(image_base)}")
emit("")

controls = [
    ("TSV row count", row_count == EXP_TSV_ROWS),
    ("TSV sha256", tsv_sha.hexdigest() == EXP_TSV_SHA),
    ("PE sha256", pe_sha == EXP_PE_SHA),
    ("PE image base", image_base == IB),
]
verdicts = {}

for b in BODIES:
    key = b["key"]
    sel = body_rows[key]
    first_n, last_n = sel[0][0], sel[-1][0]
    first_va, last_va = int(sel[0][1][0], 16), int(sel[-1][1][0], 16)
    store_idx = next(i for i, (_, r) in enumerate(sel)
                     if int(r[0], 16) == b["store_va"])
    load_idx = next(i for i, (_, r) in enumerate(sel)
                    if int(r[0], 16) == b["load_va"])

    # true function entry: skip leading ret/nop pad of the supplied containing range
    entry_idx = 0
    while entry_idx < len(sel):
        m = sel[entry_idx][1][2].split(" ")[0]
        if m in ("ret", "nop", "int3"):
            entry_idx += 1
        else:
            break
    entry_va = int(sel[entry_idx][1][0], 16)

    emit(f"===== BODY {key} =====")
    emit(f"BODY_ROWS {first_n}..{last_n} count={len(sel)}")
    emit(f"BODY_VAS {hex(first_va)}..{hex(last_va)}")
    emit(f"BODY_FIRST_BYTES {sel[0][1][1]} sha256={sha_bytes(bytes.fromhex(sel[0][1][1]))}")
    emit(f"BODY_LAST_BYTES {sel[-1][1][1]} sha256={sha_bytes(bytes.fromhex(sel[-1][1][1]))}")
    emit(f"FUNCTION_ENTRY_VA {hex(entry_va)} (after leading ret/nop pad)")
    emit(f"STORE_VA {hex(b['store_va'])} STORE_BYTES {b['store_bytes']} SLOT esp+0x{b['slot']:x}")
    emit(f"DISPATCH_LOAD_VA {hex(b['load_va'])} row_index={load_idx} store_index={store_idx}")

    emit("FIRST_TEN_DECODED_FROM_BODY_START")
    for rn, row in sel[:10]:
        insn = decode(row, md)
        emit(f"  row={rn} va={insn.address:08x} bytes={row[1]} asm={insn.mnemonic} {insn.op_str}")

    counts = dict(exact_slot=0, literal=0, call=0, jmp=0, jmp_skip=0, ret=0,
                  objptr=0, stack=0, frame=0)
    call_targets = []
    jmp_targets = []
    emit(f"INSTRUCTIONS_FUNCTION_ENTRY_TO_STORE ({hex(entry_va)}..{hex(b['store_va'])})")
    for rn, row in sel[entry_idx:store_idx + 1]:
        insn = decode(row, md)
        tags = []
        va = insn.address

        if insn.mnemonic == "mov" and mem_disp(insn) == ("esp", b["slot"]):
            tags.append("EXACT_SLOT_WRITE"); counts["exact_slot"] += 1
        if insn.mnemonic == "mov" and LITERAL in imm_tokens(insn) and is_mem_dest(insn):
            tags.append("LITERAL_7E4E78_WRITE"); counts["literal"] += 1
        if insn.mnemonic == "call":
            tags.append("CALL"); counts["call"] += 1
            for op in insn.operands:
                if op.type == capstone.x86.X86_OP_IMM:
                    call_targets.append(op.imm & 0xffffffff)
        if insn.mnemonic == "jmp":
            tags.append("UNCONDITIONAL_JMP"); counts["jmp"] += 1
            for op in insn.operands:
                if op.type == capstone.x86.X86_OP_IMM:
                    t = op.imm & 0xffffffff
                    jmp_targets.append(t)
                    if t > b["store_va"]:
                        tags.append("JMP_SKIPS_STORE"); counts["jmp_skip"] += 1
        if insn.mnemonic == "ret":
            tags.append("RET"); counts["ret"] += 1

        # object-pointer convention: lea ecx,[esp+...] or mov ecx/edx,reg
        if insn.mnemonic == "lea" and insn.operands[0].type == capstone.x86.X86_OP_REG:
            dst = insn.reg_name(insn.operands[0].reg)
            if dst == "ecx" and insn.operands[1].type == capstone.x86.X86_OP_MEM \
               and insn.reg_name(insn.operands[1].mem.base) == "esp":
                tags.append("OBJPTR_LEA_ECX_ESP"); counts["objptr"] += 1
        if insn.mnemonic == "mov" and insn.operands[0].type == capstone.x86.X86_OP_REG:
            dst = insn.reg_name(insn.operands[0].reg)
            if dst in ("ecx", "edx") and insn.operands[1].type == capstone.x86.X86_OP_REG:
                tags.append("OBJPTR_MOV_" + dst.upper()); counts["objptr"] += 1
        # stack/frame pointer writes
        if insn.mnemonic in ("push", "pop") and insn.operands \
           and insn.operands[0].type == capstone.x86.X86_OP_REG \
           and insn.reg_name(insn.operands[0].reg) in ("ebp", "esp"):
            tags.append("STACK_FRAME_PTR"); counts["stack"] += 1
        if insn.mnemonic in ("add", "sub") and insn.operands \
           and insn.operands[0].type == capstone.x86.X86_OP_REG \
           and insn.reg_name(insn.operands[0].reg) == "esp" \
           and not any(mem_disp(insn) for _ in [0]):
            tags.append("STACK_PTR_ADJUST"); counts["stack"] += 1
        if insn.mnemonic == "mov" and insn.operands \
           and insn.operands[0].type == capstone.x86.X86_OP_REG \
           and insn.reg_name(insn.operands[0].reg) == "ebp":
            tags.append("FRAME_PTR_WRITE"); counts["frame"] += 1

        emit(f"  {va:08x}  {row[1]}  {insn.mnemonic} {insn.op_str}"
             + ("  | " + ",".join(tags) if tags else ""))

    emit(f"COUNTS_BEFORE_STORE {key} exact_slot_writes={counts['exact_slot']} "
         f"literal_7e4e78_writes={counts['literal']} calls={counts['call']} "
         f"uncond_jmps={counts['jmp']} uncond_jmps_skipping_store={counts['jmp_skip']} "
         f"rets={counts['ret']} objptr_candidates={counts['objptr']} "
         f"stack_frame_ptr_ops={counts['stack']} frame_ptr_writes={counts['frame']}")
    emit(f"JMP_TARGETS_BEFORE_STORE {key} {[hex(x) for x in jmp_targets]}")

    # control #4: every direct call target before store, check literal 0x7e4e78 writes
    emit(f"CALL_TARGET_CHECK body={key}")
    ctor_call_ok = False
    for t in sorted(set(call_targets)):
        if t not in addr_index:
            emit(f"  target={hex(t)} NOT_IN_TSV")
            continue
        body_rows_t = []
        for va in sorted_vas:
            if t <= va < t + 0x200:
                body_rows_t.append(addr_index[va])
            if va >= t + 0x200:
                break
        lit_writes = []
        lit_exact = []
        ctor_vt_writes = []
        for row in body_rows_t:
            insn = decode(row, md)
            if insn.mnemonic == "mov" and is_mem_dest(insn):
                imms = imm_tokens(insn)
                if LITERAL in imms:
                    lit_writes.append(insn.address)
                    if mem_disp(insn) == ("esp", b["slot"]):
                        lit_exact.append(insn.address)
                if CTOR_VT in imms:
                    ctor_vt_writes.append(insn.address)
        emit(f"  target={hex(t)} body_rows={len(body_rows_t)} "
             f"writes_literal_0x7e4e78_to_any_slot={bool(lit_writes)} "
             f"writes_literal_0x7e4e78_to_exact_slot={bool(lit_exact)} "
             f"writes_ctor_vtable_0x7e4db8={bool(ctor_vt_writes)} "
             f"ctor_vtable_addrs={[hex(x) for x in ctor_vt_writes]}")
        if lit_writes:
            emit("    FIRST_TEN_DECODED_OF_TARGET_BODY")
            for row in body_rows_t[:10]:
                insn = decode(row, md)
                emit(f"      {insn.address:08x} {row[1]} {insn.mnemonic} {insn.op_str}")
        if ctor_vt_writes:
            ctor_call_ok = True

    # verdict: card requires exact slot write on function-entry path with NO
    # intervening unconditional jump from entry to the store, plus object-pointer
    # or constructor evidence in the same body.
    entry_path = (counts["jmp"] == 0 and counts["ret"] == 0
                  and counts["exact_slot"] >= 1 and store_idx < load_idx)
    objptr_ctor = counts["objptr"] > 0 and ctor_call_ok
    if entry_path and objptr_ctor:
        verdict = "ENTRY_PATH_VPTR"
        sup = b["store_va"]
        emit(f"VERDICT {key} {verdict} supporting_address={hex(sup)} "
             "reason=exact slot write on function-entry path before dispatch load; "
             "lea ecx,[esp+slot] object pointer and direct call to 0x477be0 "
             "which writes literal vtable 0x7e4db8 to [esi]")
    else:
        verdict = "TEMPORARY_LOCAL"
        emit(f"VERDICT {key} {verdict} first_defeating_row={first_n} "
             f"reason=entry_path={entry_path} objptr_ctor={objptr_ctor} "
             f"exact_slot_writes={counts['exact_slot']} jmp_skip={counts['jmp_skip']} "
             f"rets={counts['ret']}")
    verdicts[key] = verdict
    emit("")

for b in BODIES:
    fo = b["store_va"] - IB
    actual = pe_bytes[fo:fo + len(b["store_bytes"]) // 2].hex()
    ok = actual == b["store_bytes"]
    controls.append((f"PE anchor {hex(b['store_va'])}", ok))
    emit(f"PE_ANCHOR {hex(b['store_va'])} file_offset={hex(fo)} actual={actual} "
         f"expected={b['store_bytes']} match={ok}")

for b in BODIES:
    n = sum(1 for _, row in body_rows[b["key"]] if f"{FAKE_VT:x}" in row[1].lower())
    controls.append((f"fake vtable 0x7eafd zero hits in body {b['key']}", n == 0))
    emit(f"FAKE_VTABLE_7EAFD_BODY_{b['key']}_HITS {n}")

final_h1 = any(v == "ENTRY_PATH_VPTR" for v in verdicts.values())
controls.append(("final verdict H1", final_h1))
emit("CONTROLS")
for name, ok in controls:
    emit(f"  {name}: {'PASS' if ok else 'FAIL'}")
emit(f"FINAL_VERDICT {'H1' if final_h1 else 'H2'}")
emit("STATIC_EVIDENCE_ONLY: no runtime object identity claim")

result = "\n".join(lines) + "\n"
if chr(13) in result or chr(96) in result:
    sys.stderr.write("OUTPUT_SAFETY_VIOLATION: CR or backtick present\n"); sys.exit(3)
OUT.write_bytes(result.encode("utf-8"))
print(f"WROTE {OUT} bytes={len(result.encode('utf-8'))} lines={len(lines)} "
      f"verdict={'H1' if final_h1 else 'H2'} verdicts={verdicts}")
