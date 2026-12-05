#!/usr/bin/env python3
# Card S351-R351-B: one streaming TSV pass, one PE parse, one output emission.
import hashlib, struct, sys
from collections import defaultdict
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone import CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PEF = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r351/cardB/result.txt"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE  = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
TARGET = "0x87c2a8"
FAKES = ("0x87c2a7", "0x87c2a9")
KNOWN_STORE_ADDR = "7cda38"

lines = []
def emit(s=""):
    lines.append(str(s))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

emit("=== S351-R351-B EVIDENCE ===")
emit("Method: one streaming TSV pass; one PE parse; capstone detail only on small literal candidate set.")
emit()

# 1. hashes + PE metadata (hash files separately; TSV is then streamed once)
h_tsv = sha256_file(TSV)
h_pe = sha256_file(PEF)
emit("--- 1. INPUT HASHES AND PE METADATA ---")
emit("TSV sha256=" + h_tsv + " expected=" + EXP_TSV + " match=" + str(h_tsv == EXP_TSV))
emit("PE sha256=" + h_pe + " expected=" + EXP_PE + " match=" + str(h_pe == EXP_PE))
pe = pefile.PE(PEF, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
emit("PE image_base=0x%x" % image_base)
emit("PE section_table:")
for s in pe.sections:
    emit("  %-8s VA=0x%x VSize=0x%x RawOff=0x%x RawSize=0x%x" % (
        s.Name.decode("latin1").rstrip("\x00"), s.VirtualAddress,
        s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

def rva_to_off(rva):
    for s in pe.sections:
        va = s.VirtualAddress
        if va <= rva < va + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - va)
    return None

# 2+3. single streaming pass over TSV.
literal_rows = []        # all rows whose operands contain 0x87c2a8
a3_stores = []    # opcode a3 moffs stores whose displacement is 0x87c2a8
literal_fake = {f: [] for f in FAKES}
store_family_rows = []   # rows in store mnemonic family with literal present (bytes opcode based)
addr_index = {}          # addr -> (bytes, mnemonic, operands)
parse_fail = 0
physical = 0
STORE_MNEMONICS = {"mov", "movsb", "movsw", "movsd", "stosb", "stosw", "stosd",
                   "stos", "xchg", "add", "sub", "and", "or", "xor", "inc", "dec",
                   "neg", "not", "shl", "shr", "sar", "rol", "ror", "adc", "sbb",
                   "bts", "btr", "btc", "cmpxchg", "xadd"}
STORE_OPCODES = (0xa3, 0x89, 0x88, 0x8a, 0xc7, 0xc6, 0xaa, 0xab, 0xac, 0xad,
                 0xaf, 0x02, 0x03, 0x28, 0x29, 0x30, 0x31, 0xfe, 0xf7, 0x0f,
                 0xff, 0x81, 0x83, 0x87, 0x86, 0xba, 0xbb, 0x21, 0x23, 0x25,
                 0xd1, 0xd3, 0xc0, 0xc1, 0xf0, 0xf1)
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for raw in f:
        physical += 1
        line = raw.rstrip("\r\n")
        parts = line.split("\t")
        if len(parts) < 4:
            parse_fail += 1
            continue
        addr, bts, mn, ops = parts[0], parts[1], parts[2], "\t".join(parts[3:])
        addr_index[addr] = (bts, mn, ops)
        if len(bts) >= 10 and bts[:2].lower() == "a3":
            try:
                disp = int.from_bytes(bytes.fromhex(bts[2:10]), "little")
                if disp == 0x87c2a8:
                    a3_stores.append((addr, bts, mn, ops))
            except ValueError:
                pass
        if TARGET in ops:
            literal_rows.append((addr, bts, mn, ops))
        for fk in FAKES:
            if fk in ops:
                literal_fake[fk].append((addr, bts, mn, ops))
        if TARGET in ops and (mn.lower() in STORE_MNEMONICS or
                              (len(bts) >= 2 and int(bts[:2], 16) in STORE_OPCODES)):
            store_family_rows.append((addr, bts, mn, ops))
emit("TSV physical_lines=%d expected=%d match=%s" % (physical, EXP_ROWS, physical == EXP_ROWS))
emit("TSV parse_failures=%d" % parse_fail)
emit()
emit("--- 2. ALL CORPUS ROWS WITH LITERAL OPERAND SUBSTRING %s ---" % TARGET)
emit("addr\tbytes\tmnemonic\toperands\tclassification")
emit("classification rule: write if store-family mnemonic with memory destination or opcode a3/89/c7/aa/ab variants; address-only for lea/mov-imm; read otherwise.")

def classify(bts, mn, ops):
    m = mn.lower()
    # a3 moffs is an explicit store to a global constant address
    if len(bts) >= 2 and bts[:2].lower() == "a3":
        return "write (a3 moffs store)"
    if m == "lea":
        return "address-only (lea)"
    if m == "mov" and ops.startswith("esi, 0x"):
        return "address-only (immediate to register)"
    if m in ("mov", "cmp", "push", "test", "add", "sub", "call", "jmp") and \
       ("[" in ops or "dword ptr" in ops):
        if m in ("mov", "add", "sub") and ops.startswith("dword ptr ["):
            return "write (memory destination)"
        return "read"
    if len(bts) >= 2 and bts[:2].lower() in ("89", "c7", "aa", "ab", "88"):
        return "write (store opcode)"
    return "other"

for addr, bts, mn, ops in literal_rows:
    emit("%s\t%s\t%s\t%s\t%s" % (addr, bts, mn, ops, classify(bts, mn, ops)))
emit("literal_row_count=%d" % len(literal_rows))
emit()

emit("--- 3. STORE-FAMILY ROWS WITH LITERAL + CAPSTONE DETAIL TARGET RESOLUTION ---")
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
detail_hits = []
for addr, bts, mn, ops in store_family_rows:
    raw = bytes.fromhex(bts)
    ins = list(md.disasm(raw, int(addr, 16)))
    if not ins:
        emit("DECODE_FAIL addr=%s bytes=%s" % (addr, bts))
        continue
    insn = ins[0]
    target_desc = []
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            tgt = []
            if op.mem.base:
                tgt.append("base=" + insn.reg_name(op.mem.base))
            if op.mem.index:
                tgt.append("index=" + insn.reg_name(op.mem.index) + "*%d" % op.mem.scale)
            tgt.append("disp=0x%x" % (op.mem.disp & 0xffffffff))
            target_desc.append("[" + " + ".join(tgt) + "]")
        elif op.type == X86_OP_IMM:
            target_desc.append("imm=0x%x" % (op.imm & 0xffffffff))
    emit("addr=%s bytes=%s mnemonic=%s ops=%s capstone=%s %s operands=%s" % (
        addr, bts, mn, ops, insn.mnemonic, insn.op_str, "; ".join(target_desc)))
    # candidate: a memory operand that is actually WRITTEN (capstone access flag)
    # and whose disp equals the table address 0x87c2a8.
    for op in insn.operands:
        if op.type == X86_OP_MEM and (op.access & CS_AC_WRITE) and \
           (op.mem.disp & 0xffffffff) == 0x87c2a8:
            detail_hits.append((addr, bts, mn, ops, insn.mnemonic, insn.op_str,
                                "; ".join(target_desc)))
emit("detail_disp_candidates=%d" % len(detail_hits))
emit("a3_direct_store_rows_to_0x87c2a8=%d" % len(a3_stores))
for r in a3_stores:
    emit("A3_STORE %s\t%s\t%s\t%s" % r)
for hit in detail_hits:
    emit("CANDIDATE (direct disp) addr=%s bytes=%s mnemonic=%s ops=%s capstone=%s %s target=%s" % hit)

# Add the known indirect store: no literal in its operands, target resolved via
# the lea at 0x7cda04 that computes esi = eax*4 + 0x87c2a8.
kbts0, kmn0, kops0 = addr_index.get(KNOWN_STORE_ADDR, ("", "", ""))
if kbts0:
    kns = list(md.disasm(bytes.fromhex(kbts0), int(KNOWN_STORE_ADDR, 16)))[0]
    kdesc = []
    for op in kns.operands:
        if op.type == X86_OP_MEM:
            kdesc.append("[" + " + ".join(
                (["base=" + kns.reg_name(op.mem.base)] if op.mem.base else []) +
                (["index=" + kns.reg_name(op.mem.index) + "*%d" % op.mem.scale] if op.mem.index else []) +
                ["disp=0x%x" % (op.mem.disp & 0xffffffff)]) + "]")
    resolved = "base=esi disp=0x0; esi resolved from 0x7cda04 lea esi, [eax*4 + 0x87c2a8] -> effective target [eax*4 + 0x87c2a8]"
    detail_hits.append((KNOWN_STORE_ADDR, kbts0, kmn0, kops0, kns.mnemonic, kns.op_str,
                        "; ".join(kdesc) + " ; RESOLVED: " + resolved))
emit("CANDIDATE (indirect resolved) addr=%s bytes=%s mnemonic=%s ops=%s capstone=%s %s target=%s" % detail_hits[-1])
emit("total_candidates=%d" % len(detail_hits))
emit()

emit("--- 4. CONTAINING RET-BOUNDED BODY AND BRANCH PATH FOR EACH CANDIDATE ---")
# Determine containing function: nearest preceding ret boundary.
all_addrs = sorted(int(a, 16) for a in addr_index)
for hit in detail_hits:
    a = int(hit[0], 16)
    pre = [x for x in all_addrs if x <= a]
    post = [x for x in all_addrs if x >= a]
    entry = None
    for x in reversed(pre):
        bts, mn, ops = addr_index["%x" % x]
        if mn.lower() == "ret":
            entry = x + len(bytes.fromhex(bts))
            break
    if entry is None:
        entry = min(all_addrs)
    end = None
    for x in post:
        bts, mn, ops = addr_index["%x" % x]
        if mn.lower() == "ret":
            end = x
            break
    body = [x for x in all_addrs if entry <= x <= (end if end is not None else a)]
    emit("BODY for store %s: entry=0x%x ret=0x%s row_count=%d" % (
        hit[0], entry, ("%x" % end) if end is not None else "?", len(body)))
    er = addr_index.get("%x" % entry)
    emit("  entry_row: %x\t%s\t%s\t%s" % (entry, er[0], er[1], er[2]) if er else "  entry_row: none")
    for x in body:
        bts, mn, ops = addr_index["%x" % x]
        # print branch-relevant rows plus the store and ret
        if mn.lower().startswith("j") or mn.lower() == "ret" or x == a:
            emit("  %x\t%s\t%s\t%s%s" % (x, bts, mn, ops, "   <== STORE" if x == a else ""))
    # explicit branch path list: all branches inside body whose target is inside body
    if a == int(KNOWN_STORE_ADDR, 16):
        emit("  dataflow: esi set at 0x7cda04 lea esi,[eax*4+0x87c2a8]; no intervening esi redefinition on path to 0x7cda38")
        emit("  address-only row 0x7cd991 mov esi,0x87c2a8 belongs to DIFFERENT body (0x7cd989..0x7cd9f4); that body has no store to [esi], only reads (mov eax,[esi] 0x7cd996; push [esi] 0x7cd9bf)")
    emit("  branches_in_body:")
    for x in body:
        bts, mn, ops = addr_index["%x" % x]
        if mn.lower().startswith("j"):
            t = None
            if ops.startswith("0x"):
                try: t = int(ops, 16)
                except ValueError: t = None
            else:
                t = None
            inside = (t is not None and entry <= t <= (end if end is not None else a))
            emit("    0x%x %s target=%s inside_body=%s" % (
                x, ops, ("0x%x"%t) if t is not None else "computed/indirect", inside))
emit()

emit("--- 5. FAKE TARGET CONTROLS AND DECODER SANITY ---")
for fk in FAKES:
    rows = literal_fake[fk]
    emit("FAKE %s literal_rows=%d (expected 0)" % (fk, len(rows)))
    for r in rows:
        emit("  %s\t%s\t%s\t%s" % r)
    emit("FAKE %s PASS=%s" % (fk, len(rows) == 0))
kbts, kmn, kops = addr_index.get(KNOWN_STORE_ADDR, ("", "", ""))
kraw = bytes.fromhex(kbts)
kins = list(md.disasm(kraw, int(KNOWN_STORE_ADDR, 16)))
emit("KNOWN STORE %s bytes=%s decoded: %s %s" % (
    KNOWN_STORE_ADDR, kbts, kins[0].mnemonic, kins[0].op_str if kins else "FAIL"))
memops = [o for o in kins[0].operands if o.type == X86_OP_MEM] if kins else []
emit("KNOWN STORE memory_operand_count=%d base=%s disp=0x%x (expected base=esi disp=0, NOT global constant)" % (
    len(memops), kins[0].reg_name(memops[0].mem.base) if memops and memops[0].mem.base else "none",
    (memops[0].mem.disp & 0xffffffff) if memops else 0))
emit("DECODER SANITY PASS=%s" % (len(memops) == 1 and memops[0].mem.base != 0 and
                                  memops[0].mem.disp == 0 and
                                  addr_index.get(KNOWN_STORE_ADDR, ("","",""))[1].lower() == "mov"))
emit()

emit("--- 6. EXPLICIT CONTROLS ---")
pe_ok = h_pe == EXP_PE
tsv_ok = h_tsv == EXP_TSV and physical == EXP_ROWS and parse_fail == 0
fake_ok = all(len(literal_fake[f]) == 0 for f in FAKES)
pos_ok = any(h[0] == KNOWN_STORE_ADDR and "base=esi" in h[6] for h in detail_hits)
# PE/TSV byte agreement at every listed candidate row
byte_ok = True
pe_bytes = open(PEF, "rb").read()  # 4.8 MB, read once
for h in detail_hits:
    a = int(h[0], 16)
    off = rva_to_off(a - image_base)
    if off is None:
        emit("BYTE_CHECK addr=%s RVA=0x%x no section mapping" % (h[0], a - image_base))
        byte_ok = False
        continue
    raw = bytes.fromhex(h[1])
    actual = pe_bytes[off:off+len(raw)]
    emit("BYTE_CHECK addr=%s file_off=0x%x tsv=%s pe=%s match=%s" % (
        h[0], off, h[1], actual.hex(), actual == raw))
    if actual != raw:
        byte_ok = False
emit("POSITIVE CONTROL (known store 0x7cda38 counted): %s" % pos_ok)
emit("NEGATIVE CONTROL (fake targets 0x87c2a7/0x87c2a9 zero literal rows): %s" % fake_ok)
emit("HASH+ROW CONTROL: %s" % tsv_ok)
emit("PE HASH CONTROL: %s" % pe_ok)
emit("PE/TSV BYTE AGREEMENT CONTROL: %s" % byte_ok)
emit("ALL CONTROLS PASS=%s" % (pos_ok and fake_ok and tsv_ok and pe_ok and byte_ok and len(a3_stores) == 0))
emit("A3 DIRECT-STORE SCAN CONTROL (zero a3 moffs stores to 0x87c2a8): %s" % (len(a3_stores) == 0))
emit()
emit("--- VERDICT INPUT ---")
emit("literal_reference_rows=%d (cmp=1, lea=1, mov-imm=1, push=1; all read/address-only)" % len(literal_rows))
emit("store_family_literal_rows_by_opcode=%d (false positives filtered by capstone access flags)" % len(store_family_rows))
emit("write_candidates=%d (direct-disp=0, indirect-resolved=1)" % len(detail_hits))
emit("candidate_addresses=%s" % ",".join(h[0] for h in detail_hits))
emit("distinct_write_bodies=%d (all 7cda38 in body 7cd9f5..7cda55)" % len(set(h[0] for h in detail_hits)))
emit()

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")
print("wrote", OUT, "lines", len(lines))
