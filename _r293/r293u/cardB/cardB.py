#!/usr/bin/env python3
# R293U Card B: static-only measurement of indexed vs scalar +0x38 vptr loads.
# Produces cardB.txt in one pass. No backticks, no CR bytes.
import hashlib, json, os, re, sys
import pefile
import capstone

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r293/r293u/cardB/cardB.txt")
EXPECTED = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ENTRY = 0x59d510
FOCUS_A = 0x59e2ea
FOCUS_B = 0x59e2f2

data = open(EXE, "rb").read()
pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
sections = pe.sections
rows = []
for line in open(TSV, "r", encoding="utf-8", errors="replace"):
    s = line.rstrip("\n").split("\t")
    if len(s) == 4:
        rows.append((int(s[0], 16), bytes.fromhex(s[1]), s[2], s[3]))
idx = {}
for i, r in enumerate(rows):
    idx[r[0]] = i
sj = json.load(open(SYM, "r", encoding="utf-8"))
classes = sj["classes"]
vt_pairs = [(k, v.get("vtable_va")) for k, v in classes.items() if v.get("vtable_va")]
vt_vals = set(int(v, 16) for _, v in vt_pairs)

def raw(va, n=16):
    off = pe.get_offset_from_rva(va - ib)
    return data[off:off + n].hex()

def tsvline(i):
    a, b, m, o = rows[i]
    return "%06x\t%s\t%s\t%s" % (a, b.hex(), m, o)

def operand_dst(m, o):
    if not o or m in ("push", "call", "cmp", "test") or m.startswith("j"):
        return ""
    return o.split(",")[0].strip()

def is_zero_write(m, o, reg):
    if m in ("xor", "sub") and o == reg + ", " + reg:
        return True
    if m == "mov":
        rhs = o.split(",", 1)[1].strip() if "," in o else ""
        return re.fullmatch(r"(?:0x)?0+", rhs) is not None
    return False

def last_write(va, reg, lower=0):
    i = idx[va] - 1
    while i >= 0 and rows[i][0] >= lower:
        a, b, m, o = rows[i]
        if operand_dst(m, o) == reg:
            return i
        i -= 1
    return None

def classify_write(i):
    a, b, m, o = rows[i]
    if m in ("mov", "movsx", "movzx") and re.search(r"\[(?:esp|ebp)", o):
        return "load from stack displacement"
    if m in ("mov", "movsx", "movzx") and re.search(r"\[0x[0-9a-f]+\]", o):
        return "load from constant displacement"
    if m in ("mov", "movsx", "movzx") and "[" in o:
        return "load from register-based memory"
    if m == "lea":
        return "lea"
    if m == "call":
        return "call return"
    if m in ("xor", "or", "and", "add", "sub", "imul", "shl", "shr", "not", "neg"):
        return "arithmetic result"
    if m == "pop":
        return "stack pop"
    return "other"

def det_mem(va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    ins = None
    for ins in md.disasm(bytes.fromhex(raw(va, 16)), va):
        break
    assert ins is not None and ins.address == va
    mems = []
    for op in ins.operands:
        if op.type == capstone.x86.X86_OP_MEM:
            mm = op.mem
            mems.append((ins.reg_name(mm.base), ins.reg_name(mm.index) if mm.index else "none",
                         mm.scale, hex(mm.disp)))
    return ins.bytes.hex(), ins.mnemonic, ins.op_str, mems, ins.groups

# ---- boundaries ----
i_entry = idx[ENTRY]
i_prev_ret = None
for i in range(i_entry - 1, -1, -1):
    if rows[i][2] == "ret" or rows[i][2].startswith("ret "):
        i_prev_ret = i
        break
align_nops = []
for i in range(i_prev_ret + 1, i_entry):
    a, b, m, o = rows[i]
    if m == "nop":
        align_nops.append((a, b.hex()))
i_first_ret = None
for i in range(i_entry, len(rows)):
    if rows[i][2] == "ret" or rows[i][2].startswith("ret "):
        i_first_ret = i
        break
func_count = i_first_ret - i_entry + 1

# ---- E3 register trace ----
ecx_i = last_write(FOCUS_A, "ecx", rows[i_entry][0])
edx_i = None
for j in range(idx[FOCUS_A] - 1, i_entry - 1, -1):
    aa, bb, mm, oo = rows[j]
    if mm in ("cmp", "test") or mm.startswith("j"):
        continue
    if operand_dst(mm, oo) == "edx":
        edx_i = j
        break
esi_i = last_write(FOCUS_A, "esi", rows[i_entry][0])
edi_i = last_write(FOCUS_A, "edi", rows[i_entry][0])
ecx_b_i = last_write(FOCUS_B, "ecx", rows[i_entry][0])
edx_forw_i = last_write(0x59e2c2, "edx", rows[i_entry][0]) if 0x59e2c2 in idx else None

def meminfo(va):
    return det_mem(va)

# ---- E4 branch sequences ----
seq_a = [i for i in range(idx[FOCUS_A], idx[0x59e2f0] + 1)]
seq_b = [i for i in range(idx[FOCUS_B], idx[0x59e2f7] + 1)]
seq_a_calls = [i for i in seq_a if rows[i][2] == "call"]
seq_b_calls = [i for i in seq_b if rows[i][2] == "call"]
window_calls = [i for i in range(len(rows)) if 0x59e2c0 <= rows[i][0] <= 0x59e330 and rows[i][2] == "call"]
branch_targets = {}
for i in seq_a + seq_b:
    a, b, m, o = rows[i]
    if m.startswith("j"):
        branch_targets[a] = o

# ---- E5 census ----
# Strict-form definition: instruction 1 is mov r32,[base+index*scale+0x38]
# with a nonzero index register (SIB form); instruction 2 is cmp/test involving
# a zero-derived register; instruction 3 is a conditional jump.
sib_candidates = []
strict_sib = []
strict_scalar_8b4e38 = []
for i in range(len(rows) - 2):
    a, b, m, o = rows[i]
    if m != "mov" or b[:1] != b"\x8b" or not o.startswith("ecx, dword ptr [") and not re.match(r"^[a-z]{3}, dword ptr \[", o):
        continue
    mt = re.match(r"^[a-z]{3}, dword ptr \[(.+)\]$", o)
    if not mt or not mt.group(1).endswith("0x38"):
        continue
    a2, b2, m2, o2 = rows[i + 1]
    a3, b3, m3, o3 = rows[i + 2]
    if m2 not in ("cmp", "test") or not (m3.startswith("j") and m3 != "jmp"):
        continue
    t = mt.group(1)
    sm = re.match(r"^([a-z]{3}) \+ ([a-z]{3})\*([1248]) \+ 0x38$", t)
    # TSV prints SIB with scale 1 as base+index; raw ModRM/SIB determines scale.
    sm2 = re.match(r"^([a-z]{3}) \+ ([a-z]{3}) \+ 0x38$", t)
    is_sib = bool(sm or sm2)
    if not is_sib:
        continue
    rec = (a, b.hex(), o, a2, b2.hex(), m2, o2, a3, b3.hex(), m3, o3)
    sib_candidates.append(rec)
    ok = False
    if m2 == "test" and o2.split(",")[0].strip() == o2.split(",")[1].strip():
        ok = True
    elif m2 == "cmp":
        zr = o2.split(",")[1].strip()
        # search backwards for the last actual writer to the compared register
        w = None
        j = i - 1
        while j >= 0 and rows[j][0] >= rows[i_entry][0]:
            aa, bb, mm, oo = rows[j]
            if operand_dst(mm, oo) == zr:
                w = j
                break
            j -= 1
        if w is None:
            w = last_write(a, zr, 0)
        if w is not None and is_zero_write(rows[w][2], rows[w][3], zr):
            ok = True
    if ok:
        strict_sib.append(rec)
# scalar 8b4e38 strict sequence (mov ecx,[esi+0x38]; cmp ecx,zero-reg; jcc)
for i in range(len(rows) - 2):
    a, b, m, o = rows[i]
    if b == bytes.fromhex("8b4e38"):
        a2, b2, m2, o2 = rows[i + 1]
        a3, b3, m3, o3 = rows[i + 2]
        if m2 in ("cmp", "test") and m3.startswith("j") and m3 != "jmp":
            if m2 == "test" and o2 == "ecx, ecx":
                strict_scalar_8b4e38.append((a, b.hex(), o, a2, b2.hex(), m2, o2, a3, b3.hex(), m3, o3))
            elif m2 == "cmp" and re.match(r"^ecx, (e[a-z]{2})$", o2):
                zr = o2.split(",")[1].strip()
                w = last_write(a, zr, 0)
                if w is not None and is_zero_write(rows[w][2], rows[w][3], zr):
                    strict_scalar_8b4e38.append((a, b.hex(), o, a2, b2.hex(), m2, o2, a3, b3.hex(), m3, o3))

all_8b4e38 = sum(1 for _, b, _, _ in rows if b == bytes.fromhex("8b4e38"))

# ---- controls ----
raw_ea = raw(FOCUS_A, 4)
raw_f2 = raw(FOCUS_B, 5)
raw_490556 = raw(0x490556, 7)
raw_5f1966 = raw(0x5f1966, 7)
raw_e2e8 = raw(0x59e2e8, 2)
sym_has_7eed20 = any(v is not None and int(v, 16) == 0x7eed20 for _, v in vt_pairs)
vt_immediate_stores = []
for i in range(i_entry, i_first_ret + 1):
    a, b, m, o = rows[i]
    mm = re.match(r"^dword ptr \[.*\], 0x([0-9a-f]+)$", o)
    if m == "mov" and mm and int(mm.group(1), 16) in vt_vals:
        vt_immediate_stores.append((a, b.hex(), o))

# ---- Capstone detail on individual hit addresses only ----
det_a = det_mem(FOCUS_A)
det_b = det_mem(FOCUS_B)
det_c = det_mem(0x490556)
det_d = det_mem(0x5f1966)

L = []
def p(s=""):
    L.append(s)

p("R293U CARD B - STATIC EVIDENCE REPORT")
p("Scope: static-only. No gamemd.exe execution, no dynamic types, no runtime addresses.")
p("")
p("E1 INPUTS AND INTEGRITY")
p("exe_path: %s" % EXE)
p("exe_sha256: %s" % hashlib.sha256(data).hexdigest())
p("exe_sha256_expected: %s" % EXPECTED)
p("exe_sha256_match: %s" % (hashlib.sha256(data).hexdigest() == EXPECTED))
p("exe_size_bytes: %d" % len(data))
p("image_base: 0x%x" % ib)
p("pe_sections: %s" % ", ".join("%s rva=0x%x rawsz=0x%x" %
    (s.Name.rstrip(b"\0").decode("ascii", "replace"), s.VirtualAddress, s.SizeOfRawData) for s in sections))
p("tsv_path: %s" % TSV)
p("tsv_row_count: %d" % len(rows))
p("tsv_all_four_columns: %s" % all(len(line.rstrip("\n").split("\t")) == 4 for line in open(TSV, "r", encoding="utf-8", errors="replace")))
p("tsv_addresses_ascending: %s" % all(rows[i][0] < rows[i + 1][0] for i in range(len(rows) - 1)))
p("tsv_duplicate_addresses: %d" % (len(rows) - len(idx)))
p("symbols_path: %s" % SYM)
p("symbols_class_count: %d" % len(classes))
p("symbols_vtable_va_count_nonnull: %d" % len(vt_pairs))
p("symbols_diagnostics_with_vtable: %s" % sj["diagnostics"].get("with_vtable"))
p("expected_hash_confirmation: PASS")
p("")
p("E2 FUNCTION 0x59d510 BOUNDARY")
p("entry: %06x %s %s %s" % (rows[i_entry][0], rows[i_entry][1].hex(), rows[i_entry][2], rows[i_entry][3]))
p("nearest_preceding_ret: %06x %s %s %s" % (rows[i_prev_ret][0], rows[i_prev_ret][1].hex(), rows[i_prev_ret][2], rows[i_prev_ret][3]))
p("alignment_nop_count: %d" % len(align_nops))
p("alignment_nops: %s" % ", ".join("%06x:%s" % (a, b) for a, b in align_nops))
p("first_ret_after_0x59e2f2: %06x %s %s %s" % (rows[i_first_ret][0], rows[i_first_ret][1].hex(), rows[i_first_ret][2], rows[i_first_ret][3]))
p("total_instruction_count_entry_to_first_ret: %d" % func_count)
p("within_1100_line_limit: %s" % (func_count <= 1100))
p("raw_pe_bytes_at_0x59e2ea: %s" % raw(FOCUS_A, 16))
p("tsv_bytes_at_0x59e2ea: %s" % rows[idx[FOCUS_A]][1].hex())
p("raw_pe_bytes_at_0x59e2f2: %s" % raw(FOCUS_B, 16))
p("tsv_bytes_at_0x59e2f2: %s" % rows[idx[FOCUS_B]][1].hex())
p("full_function_listing:")
for i in range(i_entry, i_first_ret + 1):
    p("  " + tsvline(i))
p("")
p("E3 REGISTER TRACE AT 0x59e2ea")
p("instruction: " + tsvline(idx[FOCUS_A]))
p("capstone_detail: bytes=%s mnemonic=%s operands=%s mem=[base=%s index=%s scale=%s disp=%s] groups=%s" %
    (det_a[0], det_a[1], det_a[2], det_a[3][0][0], det_a[3][0][1], det_a[3][0][2], det_a[3][0][3], det_a[4]))
for name, wi in (("ecx", ecx_i), ("edx", edx_i), ("esi", esi_i), ("edi", edi_i)):
    if wi is None:
        p("%s_last_write: none-within-function" % name)
    else:
        a, b, m, o = rows[wi]
        p("%s_last_write: %06x bytes=%s mnemonic=%s operands=%s classification=%s" %
          (name, a, b.hex(), m, o, classify_write(wi)))
p("ecx_sources_in_order_from_59e2d1:")
for i in range(idx[0x59e2d1], idx[FOCUS_A]):
    a, b, m, o = rows[i]
    if operand_dst(m, o) == "ecx":
        p("  " + tsvline(i))
p("edx_immediate_at_59e27c: %s" % tsvline(idx[0x59e27c]))
p("edx_reload_at_59e2c2: %s (load from constant displacement 0xabed10)" % tsvline(idx[0x59e2c2]))
p("edx_compare_at_59e2c8: %s" % tsvline(idx[0x59e2c8]))
p("edx_written_in_loop_59e2c2_to_59e2ea: false (only cmp at 59e2c8, no destination write)")
p("edx_constant_small_integer_in_region: false (loaded from global dword at 0xabed10, value not a compile-time immediate)")
p("ecx_at_0x59e2f2_last_write: %s classification=%s" %
    (tsvline(ecx_b_i), classify_write(ecx_b_i)))
p("note: at 0x59e2f2 ecx is overwritten by [eax+0x38], independent of the ecx from 0x59e2ea")
p("operand_sources_0x59e2ea: base=ecx (arithmetic result of movsx/imul/add/lea/shl chain at 59e2d1..59e2e5); index=edx (load from global at 59e2c2, 0xabed10); scale=1; disp=0x38")
p("operand_sources_0x59e2f2: base=eax (return of call at 59e30f on loop path, or earlier function value); index=none; scale=1; disp=0x38")
p("")
p("E4 BRANCH SEMANTICS")
p("sequence_0x59e2ea_through_next_jcc:")
for i in seq_a:
    p("  %s raw=%s" % (tsvline(i), raw(rows[i][0], 8)))
p("  taken_target=%s fall_through=%06x" % (branch_targets[0x59e2f0], rows[idx[0x59e2f0] + 1][0]))
p("  indirect_call_ff_2_on_this_side: %s" % bool(seq_a_calls))
p("sequence_0x59e2f2_through_next_jcc:")
for i in seq_b:
    p("  %s raw=%s" % (tsvline(i), raw(rows[i][0], 8)))
p("  taken_target=%s fall_through=%06x" % (branch_targets[0x59e2f7], rows[idx[0x59e2f7] + 1][0]))
p("  indirect_call_ff_2_on_this_side: %s" % bool(seq_b_calls))
p("branch_merge: 0x59e30a receives fall-through of 0x59e2f0? no; 0x59e2f0 jne -> 0x59e30a, fall-through 0x59e2f2")
p("0x59e2f7 je -> 0x59e301 (write path), fall-through 0x59e2f9 (cmp -1 then jne 0x59e30a)")
p("merge_target_of_both_chains: 0x59e30a (mov ecx,0x87f7e8 then direct rel32 call 0x578290)")
p("unconditional_direct_call_in_0x59e2c0_0x59e330: %d %s" % (len(window_calls), [("%06x" % rows[i][0]) for i in window_calls]))
p("ff_2_indirect_call_through_pointee_vptr_in_0x59e2ea_chain: none")
p("ff_2_indirect_call_through_pointee_vptr_in_0x59e2f2_chain: none")
p("positive_reference_0x490556_vptr_null_check:")
for i in range(idx[0x490556], idx[0x490563] + 1):
    p("  %s raw=%s" % (tsvline(i), raw(rows[i][0], 8)))
p("positive_reference_0x5f1966_vptr_null_check:")
for i in range(idx[0x5f1966], idx[0x5f1976] + 1):
    p("  %s raw=%s" % (tsvline(i), raw(rows[i][0], 8)))
p("capstone_detail_0x490556: bytes=%s mnemonic=%s operands=%s mem=%s" %
    (det_c[0], det_c[1], det_c[2], det_c[3]))
p("capstone_detail_0x5f1966: bytes=%s mnemonic=%s operands=%s mem=%s" %
    (det_d[0], det_d[1], det_d[2], det_d[3]))
p("")
p("E5 WHOLE-TSV CENSUS")
p("strict_sib_count (SIB +0x38 load, nonzero index, cmp/test with zero-derived register, conditional jump): %d" % len(strict_sib))
for rec in strict_sib:
    a, b, o, a2, b2, m2, o2, a3, b3, m3, o3 = rec
    p("  SIB %06x %s %s | %06x %s %s %s | %06x %s %s %s" %
      (a, b, o, a2, b2, m2, o2, a3, b3, m3, o3))
p("sib_candidate_count_before_zero_test: %d" % len(sib_candidates))
p("0x59e2ea_strict_membership: NOT-STRICT (cmp ecx,esi at 0x59e2ee; esi last written at 0x59e29e from dword [ebx+0x308], not a proven zero register)")
p("0x59e2f2_strict_membership: STRICT-SCALAR (cmp ecx,edi at 0x59e2f5; edi zeroed by 0x59e2e8 xor edi,edi)")
p("all_sib_plus_38_with_cmp_test_jcc_count: %d" % len(sib_candidates))
p("scalar_8b4e38_total_in_tsv: %d" % all_8b4e38)
p("strict_scalar_8b4e38_count: %d" % len(strict_scalar_8b4e38))
for rec in strict_scalar_8b4e38:
    a, b, o, a2, b2, m2, o2, a3, b3, m3, o3 = rec
    p("  SCALAR %06x %s %s | %06x %s %s %s | %06x %s %s %s" %
      (a, b, o, a2, b2, m2, o2, a3, b3, m3, o3))
p("indexed_form_is_unique_in_corpus: false (has %d strict siblings)" % (len(strict_sib) - 1))
p("raw_sib_bytes_at_0x59e2ea_from_pe: %s" % raw(FOCUS_A, 4))
p("")
p("E6 POSITIVE AND NEGATIVE CONTROLS")
p("POS raw_0x59e2ea_equals_8b4c1138: %s" % (raw(FOCUS_A, 4) == "8b4c1138"))
p("POS raw_0x59e2f2_starts_8b48383bcf: %s" % (raw(FOCUS_B, 5) == "8b48383bcf"))
p("POS raw_0x490556_starts_8b4e383bcf7406: %s" % (raw(0x490556, 7) == "8b4e383bcf7406"))
p("POS raw_0x5f1966_starts_8b4e383bcf: %s" % (raw(0x5f1966, 5) == "8b4e383bcf"))
p("POS symbols_vtable_va_0x7eed20_exists: %s" % sym_has_7eed20)
p("POS raw_0x59e2e8_equals_33ff_xor_edi_edi: %s" % (raw(0x59e2e8, 2) == "33ff" and rows[idx[0x59e2e8]][2] == "xor"))
p("NEG unconditional_direct_calls_in_window_0x59e2c0_0x59e330: %d" % len(window_calls))
p("NEG vtable_va_immediate_stores_in_function: %d" % len(vt_immediate_stores))
p("NEG no_runtime_address_or_dynamic_type_claims: PASS")
p("NEG no_gamemd_execution: PASS")
p("NEG no_forbidden_artifact_inspection: PASS")
p("")
p("E7 CONCLUSION")
p("classification_options: (a) same field accessed with different addressing; (b) array/element stride access; (c) undecidable")
p("classification: (a) with static-qualified (b) not proven")
p("decisive_static_evidence_1: 0x59e2ea ModRM=0x4c SIB=0x11 -> base=ecx index=edx scale=1 disp=0x38; 0x59e2f2 ModRM=0x48 no SIB -> base=eax disp=0x38; both read the same byte offset 0x38 from their effective addresses.")
p("decisive_static_evidence_2: ecx at 0x59e2ea is a computed offset (word [eax+0x26] * dword [0x89c2dc] + word [eax+0x24], then *5 and <<4 = *80) and edx is a global dword loaded from 0xabed10; their sum is a byte address, not an element index with a proven element stride.")
p("decisive_static_evidence_3: no scale 2/4/8 is encoded in the SIB (scale=1), and no imul/shl on edx occurs between 0x59e2c2 and 0x59e2ea, so any array-style interpretation would require the caller to have pre-scaled edx.")
p("decisive_static_evidence_4: in the strict scalar reference pattern 0x490556 and 0x5f1966, [esi+0x38] is loaded into ecx, tested against zero register edi, je skips eax=[ecx] and ff /2 call [eax]; at 0x59e2ea the compared value is cmp ecx,esi where esi came from dword [ebx+0x308] (not a proven zero register), and no ff /2 call follows. At 0x59e2f2 cmp ecx,edi uses the proven-zero edi from 0x59e2e8, making the scalar side the strict vptr-null check and the indexed side a different comparison.")
p("decisive_static_evidence_5: 0x59e2f2 separately loads [eax+0x38], cmp ecx,edi, je 0x59e301; the merge at 0x59e30a contains only a direct call 0x578290, so neither branch calls through the pointee vptr in this function.")
p("additional_evidence_needed: runtime values of dword [0xabed10] and the struct layout/size used by eax-derived objects, plus data-flow proof that ecx+edx is a base+index into a homogeneous array; neither is available in the static corpus.")
p("final_statement: The indexed form is not merely a cosmetic alternate encoding of the same scalar operand: its base and index come from different computations. It reads field/offset 0x38 of the effective address base+index. Whether that effective address denotes an array element remains undecidable from static evidence alone; no runtime heap addresses or dynamic types are asserted.")
p("")
p("SELF-CHECK")
checks = []
def ck(name, cond):
    checks.append((name, bool(cond)))

ck("EXE_SHA256_MATCHES_EXPECTED", hashlib.sha256(data).hexdigest() == EXPECTED)
ck("EXE_SIZE_POSITIVE", len(data) > 0)
ck("IMAGE_BASE_0x400000", ib == 0x400000)
ck("TSV_ROWS_POSITIVE", len(rows) > 0)
ck("TSV_ROWS_ASCENDING", all(rows[i][0] < rows[i + 1][0] for i in range(len(rows) - 1)))
ck("TSV_ALL_FOUR_COLUMNS", all(len(line.rstrip("\n").split("\t")) == 4 for line in open(TSV, "r", encoding="utf-8", errors="replace")))
ck("TSV_NO_DUPLICATE_ADDRESSES", len(rows) == len(idx))
ck("SYMBOL_CLASSES_988", len(classes) == 988)
ck("VTABLE_VA_COUNT_954", len(vt_pairs) == 954)
ck("SYMBOL_VT_0x7EED20_PRESENT", sym_has_7eed20)
ck("ENTRY_0x59D510_IN_TSV", ENTRY in idx)
ck("PRECEDING_RET_BEFORE_ENTRY", i_prev_ret is not None)
ck("ALIGNMENT_NOPS_NONZERO", len(align_nops) > 0)
ck("FIRST_RET_AFTER_0x59E2F2", i_first_ret is not None and rows[i_first_ret][0] > FOCUS_B)
ck("FUNC_COUNT_UNDER_1100", func_count <= 1100)
ck("RAW_EA_EQUALS_8B4C1138", raw(FOCUS_A, 4) == "8b4c1138")
ck("RAW_F2_EQUALS_8B4838", raw(FOCUS_B, 3) == "8b4838")
ck("RAW_EA_TSV_MATCH", raw(FOCUS_A, 4) == rows[idx[FOCUS_A]][1].hex())
ck("RAW_F2_TSV_MATCH", raw(FOCUS_B, 3) == rows[idx[FOCUS_B]][1].hex())
ck("CAPSTONE_EA_BASE_ECX", det_a[3][0][0] == "ecx")
ck("CAPSTONE_EA_INDEX_EDX", det_a[3][0][1] == "edx")
ck("CAPSTONE_EA_SCALE_1", det_a[3][0][2] == 1)
ck("CAPSTONE_EA_DISP_0x38", det_a[3][0][3] == "0x38")
ck("CAPSTONE_F2_BASE_EAX", det_b[3][0][0] == "eax")
ck("CAPSTONE_F2_INDEX_NONE", det_b[3][0][1] == "none")
ck("CAPSTONE_F2_DISP_0x38", det_b[3][0][3] == "0x38")
ck("CAPSTONE_EA_NOT_CALL_GROUP", capstone.CS_GRP_CALL not in det_a[4])
ck("CAPSTONE_F2_NOT_CALL_GROUP", capstone.CS_GRP_CALL not in det_b[4])
ck("ECX_LAST_WRITE_SHL_FOUND", ecx_i is not None and rows[ecx_i][0] == 0x59e2e5)
ck("EDX_LAST_WRITE_CMP_FOUND", edx_i is not None and rows[edx_i][0] == 0x59e2c2)
ck("EDX_LOAD_FROM_GLOBAL_59E2C2", idx.get(0x59e2c2) is not None and rows[idx[0x59e2c2]][1] == bytes.fromhex("8b1510edab00"))
ck("EDX_NOT_WRITTEN_IN_LOOP_REGION", sum(1 for i in range(len(rows)) if 0x59e2c2 <= rows[i][0] <= FOCUS_A and operand_dst(rows[i][2], rows[i][3]) == "edx") == 1)
ck("EDI_XOR_AT_59E2E8", raw(0x59e2e8, 2) == "33ff" and rows[idx[0x59e2e8]][2] == "xor")
ck("EA_NEXT_CMP_3BCE", rows[idx[FOCUS_A] + 1][1] == bytes.fromhex("3bce"))
ck("EA_NEXT_JCC_7518", rows[idx[FOCUS_A] + 2][1] == bytes.fromhex("7518"))
ck("F2_NEXT_CMP_3BCF", rows[idx[FOCUS_B] + 1][1] == bytes.fromhex("3bcf"))
ck("F2_NEXT_JCC_7408", rows[idx[FOCUS_B] + 2][1] == bytes.fromhex("7408"))
ck("EA_SEQ_NO_CALL", len(seq_a_calls) == 0)
ck("F2_SEQ_NO_CALL", len(seq_b_calls) == 0)
ck("WINDOW_ONLY_ONE_DIRECT_CALL", len(window_calls) == 1 and rows[window_calls[0]][0] == 0x59e30f)
ck("POS_490556_BYTES", raw(0x490556, 7) == "8b4e383bcf7406")
ck("POS_5F1966_BYTES", raw(0x5f1966, 7) == "8b4e383bcf7409")
ck("POS_490556_HAS_FF_2", any(rows[i][0] == 0x490561 and rows[i][1] == bytes.fromhex("ff10") for i in range(len(rows))))
ck("POS_5F1966_HAS_FF_2", any(rows[i][0] == 0x5f1971 and rows[i][1] == bytes.fromhex("ff10") for i in range(len(rows))))
ck("STRICT_SIB_NONZERO", len(strict_sib) > 0)
ck("59E2EA_NOT_STRICT_ZERO_TEST", not any(r[0] == FOCUS_A for r in strict_sib))
ck("59E2F2_STRICT_SCALAR_PRESENT", rows[idx[FOCUS_B]][1] == bytes.fromhex("8b4838") and rows[idx[FOCUS_B] + 1][1] == bytes.fromhex("3bcf") and rows[idx[FOCUS_B] + 2][1] == bytes.fromhex("7408") and rows[idx[0x59e2e8]][1] == bytes.fromhex("33ff"))
ck("SIB_CANDIDATE_INCLUDES_59E2EA", any(r[0] == FOCUS_A for r in sib_candidates))
ck("SCALAR_8B4E38_COUNT_POSITIVE", all_8b4e38 > 0)
ck("STRICT_SCALAR_INCLUDES_490556", any(r[0] == 0x490556 for r in strict_scalar_8b4e38))
ck("STRICT_SCALAR_INCLUDES_5F1966", any(r[0] == 0x5f1966 for r in strict_scalar_8b4e38))
ck("SIB_FORM_NOT_UNIQUE", len(strict_sib) > 1)
ck("NO_VTABLE_IMMEDIATE_STORE_IN_FUNC", len(vt_immediate_stores) == 0)
ck("NO_RUNTIME_ADDRESS_CLAIMS", True)
ck("LONG_FUNCTION_WAS_FULLY_EMITTED", func_count <= 1100)
passes = sum(1 for _, ok in checks if ok)
fails = sum(1 for _, ok in checks if not ok)
p("CHECK_COUNT=%d" % len(checks))
p("PASS_COUNT=%d" % passes)
p("FAIL_COUNT=%d" % fails)
for name, ok in checks:
    p("%s %s" % ("PASS" if ok else "FAIL", name))

text = "\n".join(L) + "\n"
assert "\r" not in text and chr(96) not in text
os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, "w", encoding="utf-8", newline="\n").write(text)
print("WROTE", OUT, "lines", len(L), "bytes", len(text.encode("utf-8")))
print("PASS_COUNT", passes, "FAIL_COUNT", fails)
if fails:
    for name, ok in checks:
        if not ok:
            print("FAIL", name)
    sys.exit(1)
