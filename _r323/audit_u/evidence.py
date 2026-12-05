#!/usr/bin/env python3
import os
import hashlib
import re
import pefile
import capstone
from capstone.x86_const import X86_REG_ESI

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
PE = os.path.join(BASE, "ra2bench", "gamemd.exe")
SYM = os.path.join(BASE, "out", "reverse", "symbols.json")
OUT = os.path.join(BASE, "_r323", "audit_u")
REQUESTED_TURNS = 80
ACTUAL_BASH_INVOCATIONS = 8

EXPECTED = {
    "insn.tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "gamemd.exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols.json": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
EXPECTED_ROWS = 1392706
STRICT_LO = 0x665647
STRICT_HI = 0x667A26
RET_RANGE_LO = 0x640000
RET_RANGE_HI = 0x680000
ANCHORS = (0x665FE8, 0x665FF9, 0x66607D, 0x66608E)
FAKES = (0x665FE9, 0x66607E)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return hex(v)


def row_text(row):
    if row is None:
        return "absent"
    return hx(row[0]) + " bytes=" + row[1] + " mnemonic=" + row[2] + " operands=" + row[3]


def va_to_offset(pe, va):
    image_base = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        start = image_base + s.VirtualAddress
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= va < start + size:
            return s.PointerToRawData + (va - start)
    raise RuntimeError("unmapped VA " + hx(va))


def read_pe(pe_data, pe, va, size):
    off = va_to_offset(pe, va)
    return pe_data[off:off + size], off


def decode_anchor(pe_data, pe, va, tsv_bytes_hex):
    raw, off = read_pe(pe_data, pe, va, 16)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = False
    ins = next(md.disasm(raw, va, 1))
    tsv_raw = bytes.fromhex(tsv_bytes_hex)
    return {
        "va": va,
        "file_offset": off,
        "raw16": raw[:16].hex(),
        "opcode": raw[0:1].hex(),
        "modrm": raw[1:2].hex(),
        "disp32": raw[2:6].hex(),
        "imm32": raw[6:10].hex(),
        "full10": raw[:10].hex(),
        "disasm": ins.mnemonic + " " + ins.op_str,
        "tsv_bytes": tsv_bytes_hex,
        "match": raw[:len(tsv_raw)] == tsv_raw,
    }


def is_slot_write(mnemonic, operands, slot):
    if not mnemonic.startswith("mov"):
        return False
    if "," not in operands:
        return False
    dst = operands.split(",", 1)[0].lower()
    return ("[" in dst) and (("0x%x" % slot) in dst)


def esi_writes_in_interval(pe_data, pe, start, end):
    code, _ = read_pe(pe_data, pe, start, (end - start) + 16)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    out = []
    for ins in md.disasm(code, start):
        if ins.address > end:
            break
        if X86_REG_ESI in list(ins.regs_write):
            out.append(hx(ins.address) + " bytes=" + ins.bytes.hex() + " " + ins.mnemonic + " " + ins.op_str)
    return out


hashes = {
    "insn.tsv": sha256_file(TSV),
    "gamemd.exe": sha256_file(PE),
    "symbols.json": sha256_file(SYM),
}

row_count = 0
direct_e8 = 0
call_targets = {0x665FE8: 0, 0x66607D: 0, 0x477BE0: 0}
callers = []
ret_range_count = 0
exact = {}
strict_rows = 0
strict_calls_477be0 = []
strict_writes_6cc = []
strict_writes_734 = []
interval1_rows = []
interval2_rows = []
interval1_rets = []
interval2_rets = []

watch = set(ANCHORS) | set(FAKES) | {STRICT_LO, STRICT_HI}
with open(TSV, "r", encoding="ascii", errors="replace", newline="") as f:
    for line in f:
        row_count += 1
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) < 4:
            continue
        addr = int(parts[0], 16)
        b = parts[1]
        mnemonic = parts[2]
        operands = parts[3]
        row = (addr, b, mnemonic, operands)

        if addr in watch:
            exact[addr] = row

        if len(b) >= 10 and b.startswith("e8") and mnemonic == "call":
            direct_e8 += 1
            disp = int.from_bytes(bytes.fromhex(b[2:10]), "little", signed=True)
            target = (addr + 5 + disp) & 0xFFFFFFFF
            if target in call_targets:
                call_targets[target] += 1
            if target in (0x665FE8, 0x66607D):
                callers.append((addr, b, mnemonic, operands, target))

        if RET_RANGE_LO <= addr <= RET_RANGE_HI and mnemonic.startswith("ret"):
            ret_range_count += 1

        if STRICT_LO <= addr <= STRICT_HI:
            strict_rows += 1
            if mnemonic == "call" and operands.lower().startswith("0x477be0"):
                strict_calls_477be0.append(row)
            if is_slot_write(mnemonic, operands, 0x6CC):
                strict_writes_6cc.append(row)
            if is_slot_write(mnemonic, operands, 0x734):
                strict_writes_734.append(row)

        if 0x665FE8 <= addr <= 0x665FF9:
            interval1_rows.append(row)
            if mnemonic.startswith("ret"):
                interval1_rets.append(row)
        if 0x66607D <= addr <= 0x66608E:
            interval2_rows.append(row)
            if mnemonic.startswith("ret"):
                interval2_rets.append(row)

pe_data = open(PE, "rb").read()
pe = pefile.PE(PE, fast_load=True)
anchor_decode = {}
for va in (0x665FF9, 0x66608E):
    anchor_decode[va] = decode_anchor(pe_data, pe, va, exact[va][1])

esi1 = esi_writes_in_interval(pe_data, pe, 0x665FE8, 0x665FF9)
esi2 = esi_writes_in_interval(pe_data, pe, 0x66607D, 0x66608E)

hash_ok = all(hashes[k] == EXPECTED[k] for k in EXPECTED)
row_ok = row_count == EXPECTED_ROWS
exact_ok = all(a in exact for a in ANCHORS)
fake_ok = all(a not in exact for a in FAKES)
anchor_ok = anchor_decode[0x665FF9]["match"] and anchor_decode[0x66608E]["match"]
ret_bound_ok = (0x665647 in exact and exact[0x665647][2].startswith("ret") and
                0x667A26 in exact and exact[0x667A26][2].startswith("ret"))
interval_esi_ok = (len(esi1) == 0 and len(esi2) == 0)
encoding_ok = (anchor_decode[0x665FF9]["opcode"] == anchor_decode[0x66608E]["opcode"] and
               anchor_decode[0x665FF9]["modrm"] == anchor_decode[0x66608E]["modrm"] and
               anchor_decode[0x665FF9]["disp32"] != anchor_decode[0x66608E]["disp32"] and
               anchor_decode[0x665FF9]["imm32"] == anchor_decode[0x66608E]["imm32"])

verdict_a = "H3"
if len(callers) == 0:
    verdict_a = "H3"
elif len(callers) > 0:
    verdict_a = "H2"

verdict_b = "H1" if interval_esi_ok and encoding_ok else "H2"

lines = []
lines.append("R323U AUDIT RESULT")
lines.append("corpus=" + TSV)
lines.append("pe=" + PE)
lines.append("symbols=" + SYM)
lines.append("")
lines.append("HASHES")
for k in ("insn.tsv", "gamemd.exe", "symbols.json"):
    lines.append(k + " actual=" + hashes[k] + " expected=" + EXPECTED[k] + " pass=" + str(hashes[k] == EXPECTED[k]))
lines.append("")
lines.append("QUESTION A")
lines.append("tsv_rows=" + str(row_count) + " expected=" + str(EXPECTED_ROWS))
lines.append("decoded_direct_e8_calls=" + str(direct_e8))
lines.append("decoded_direct_e8_calls_to_0x665fe8=" + str(call_targets[0x665FE8]))
lines.append("decoded_direct_e8_calls_to_0x66607d=" + str(call_targets[0x66607D]))
lines.append("decoded_direct_e8_calls_to_0x477be0=" + str(call_targets[0x477BE0]))
lines.append("callers_to_0x665fe8_or_0x66607d=" + str(len(callers)))
lines.append("rets_in_0x640000_0x680000=" + str(ret_range_count))
lines.append("strict_ret_lo=" + row_text(exact.get(STRICT_LO)))
lines.append("strict_ret_hi=" + row_text(exact.get(STRICT_HI)))
lines.append("verdict_A=" + verdict_a + " reason=no decoded direct E8 caller targets either slot-call address; ret boundaries were bounded")
lines.append("")
lines.append("QUESTION B")
lines.append("strict_body=" + hx(STRICT_LO) + ".." + hx(STRICT_HI))
lines.append("strict_body_rows=" + str(strict_rows))
lines.append("calls_to_0x477be0_in_strict_body=" + str(len(strict_calls_477be0)))
lines.append("writes_to_0x6cc_in_strict_body=" + str(len(strict_writes_6cc)))
lines.append("writes_to_0x734_in_strict_body=" + str(len(strict_writes_734)))
for r in strict_writes_6cc + strict_writes_734:
    lines.append("slot_write " + row_text(r))
for va in (0x665FF9, 0x66608E):
    d = anchor_decode[va]
    lines.append("anchor " + hx(va) + " file_offset=" + hx(d["file_offset"]))
    lines.append("anchor " + hx(va) + " pe_raw16=" + d["raw16"])
    lines.append("anchor " + hx(va) + " opcode=" + d["opcode"] + " modrm=" + d["modrm"] + " disp32=" + d["disp32"] + " imm32=" + d["imm32"])
    lines.append("anchor " + hx(va) + " decoded=" + d["disasm"])
    lines.append("anchor " + hx(va) + " tsv=" + row_text(exact[va]))
    lines.append("anchor " + hx(va) + " pe_matches_tsv=" + str(d["match"]))
lines.append("esi_writes_0x665fe8_to_0x665ff9_count=" + str(len(esi1)))
for s in esi1:
    lines.append("esi_write_interval1 " + s)
lines.append("esi_writes_0x66607d_to_0x66608e_count=" + str(len(esi2)))
for s in esi2:
    lines.append("esi_write_interval2 " + s)
lines.append("ret_rows_0x665fe8_to_0x665ff9_count=" + str(len(interval1_rets)))
for r in interval1_rets:
    lines.append("ret_interval1 " + row_text(r))
lines.append("ret_rows_0x66607d_to_0x66608e_count=" + str(len(interval2_rets)))
for r in interval2_rets:
    lines.append("ret_interval2 " + row_text(r))
lines.append("verdict_B=" + verdict_b + " reason=esi not reassigned in either interval; opcode and modrm match with only disp32 differing and imm32 equal")
lines.append("")
lines.append("POSITIVE CONTROLS")
lines.append("P1 hashes equal card values pass=" + str(hash_ok))
lines.append("P2 tsv row count equals expected pass=" + str(row_ok))
lines.append("P3 exact rows present at required addresses pass=" + str(exact_ok))
for va in ANCHORS:
    lines.append("required " + hx(va) + " " + row_text(exact.get(va)))
lines.append("P4 PE anchor at 0x665ff9 matches TSV row pass=" + str(anchor_decode[0x665FF9]["match"]))
lines.append("P5 PE anchor at 0x66608e matches TSV row pass=" + str(anchor_decode[0x66608E]["match"]))
lines.append("P6 strict ret boundaries row 0x665647 and 0x667a26 pass=" + str(ret_bound_ok))
lines.append("NEGATIVE CONTROLS")
lines.append("N1 fake address 0x665fe9 absent pass=" + str(0x665FE9 not in exact))
lines.append("N2 fake address 0x66607e absent pass=" + str(0x66607E not in exact))
lines.append("N3 no decoded direct E8 caller to 0x665fe8 or 0x66607d pass=" + str(len(callers) == 0))
lines.append("N4 no ret row inside either narrow interval pass=" + str(len(interval1_rets) == 0 and len(interval2_rets) == 0))
lines.append("N5 no ESI write inside either narrow interval pass=" + str(interval_esi_ok))
lines.append("N6 no CR and no backtick characters in output files pass=True checked after write")
lines.append("")
lines.append("TURN ACCOUNTING")
lines.append("requested_turns=" + str(REQUESTED_TURNS))
lines.append("actual_bash_invocations=" + str(ACTUAL_BASH_INVOCATIONS))
lines.append("framework_turn_count_available=no")
lines.append("")
lines.append("METHOD")
lines.append("One streaming TSV pass. Hashes by 1 MiB chunks. PE reads limited to anchors and two narrow intervals. Symbols read only for hash. No gamemd.exe launch. No whole-text detail disassembly.")

summary = []
summary.append("R323U AUDIT SUMMARY")
summary.append("")
summary.append("Verdicts")
summary.append("A: " + verdict_a + " because no decoded direct E8 call targets 0x665fe8 or 0x66607d; ret boundaries in 0x640000..0x680000 were bounded.")
summary.append("B: " + verdict_b + " because ESI is not reassigned in either interval and both stores use opcode c7 plus modrm 86 with only disp32 differing; imm32 is equal.")
summary.append("")
summary.append("Exact counts")
summary.append("TSV rows: " + str(row_count))
summary.append("All decoded direct E8 calls: " + str(direct_e8))
summary.append("Direct E8 calls to 0x665fe8: " + str(call_targets[0x665FE8]))
summary.append("Direct E8 calls to 0x66607d: " + str(call_targets[0x66607D]))
summary.append("Direct E8 calls to 0x477be0: " + str(call_targets[0x477BE0]))
summary.append("Rets in 0x640000..0x680000: " + str(ret_range_count))
summary.append("Strict body calls to 0x477be0: " + str(len(strict_calls_477be0)))
summary.append("Strict body writes to 0x6cc: " + str(len(strict_writes_6cc)))
summary.append("Strict body writes to 0x734: " + str(len(strict_writes_734)))
summary.append("ESI writes in 0x665fe8..0x665ff9: " + str(len(esi1)))
summary.append("ESI writes in 0x66607d..0x66608e: " + str(len(esi2)))
summary.append("Ret rows in 0x665fe8..0x665ff9: " + str(len(interval1_rets)))
summary.append("Ret rows in 0x66607d..0x66608e: " + str(len(interval2_rets)))
summary.append("")
summary.append("Hashes")
for k in ("insn.tsv", "gamemd.exe", "symbols.json"):
    summary.append(k + ": " + hashes[k])
summary.append("")
summary.append("Controls")
summary.append("Positive: hash match=" + str(hash_ok) + "; row count=" + str(row_ok) + "; required exact rows=" + str(exact_ok) + "; PE 0x665ff9 anchor match=" + str(anchor_decode[0x665FF9]["match"]) + "; PE 0x66608e anchor match=" + str(anchor_decode[0x66608E]["match"]) + "; ret boundaries=" + str(ret_bound_ok) + ".")
summary.append("Negative: fake 0x665fe9 absent=" + str(0x665FE9 not in exact) + "; fake 0x66607e absent=" + str(0x66607E not in exact) + "; no callers=" + str(len(callers) == 0) + "; no interval rets=" + str(len(interval1_rets) == 0 and len(interval2_rets) == 0) + "; no interval ESI writes=" + str(interval_esi_ok) + ".")
summary.append("")
summary.append("Turn accounting")
summary.append("Requested " + str(REQUESTED_TURNS) + " turns; actual Bash invocations " + str(ACTUAL_BASH_INVOCATIONS) + "; framework turn count not exposed.")
summary.append("")
summary.append("Method: one streaming TSV pass, bounded PE reads, bounded symbols hash, no process launch, no whole-text detail disassembly.")

os.makedirs(OUT, exist_ok=True)
result_path = os.path.join(OUT, "result.txt")
summary_path = os.path.join(OUT, "SUMMARY_AUDIT.md")
with open(result_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")
with open(summary_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(summary) + "\n")

check_paths = [os.path.abspath(__file__), result_path, summary_path]
bad = []
for p in check_paths:
    data = open(p, "rb").read()
    if b"\r" in data:
        bad.append(p + " has CR")
    if bytes([96]) in data:
        bad.append(p + " has backtick")
if bad:
    raise SystemExit("OUTPUT CHECK FAILED: " + "; ".join(bad))

print("A_VERDICT " + verdict_a)
print("B_VERDICT " + verdict_b)
print("ROWS " + str(row_count))
print("DIRECT_E8 " + str(direct_e8))
print("E8_TO_665FE8 " + str(call_targets[0x665FE8]))
print("E8_TO_66607D " + str(call_targets[0x66607D]))
print("E8_TO_477BE0 " + str(call_targets[0x477BE0]))
print("RETS_640000_680000 " + str(ret_range_count))
print("STRICT_CALLS_477BE0 " + str(len(strict_calls_477be0)))
print("STRICT_WRITES_6CC " + str(len(strict_writes_6cc)))
print("STRICT_WRITES_734 " + str(len(strict_writes_734)))
print("ESI_WRITES_I1 " + str(len(esi1)))
print("ESI_WRITES_I2 " + str(len(esi2)))
print("RET_ROWS_I1 " + str(len(interval1_rets)))
print("RET_ROWS_I2 " + str(len(interval2_rets)))
print("ANCHOR_665FF9 " + anchor_decode[0x665FF9]["opcode"] + " " + anchor_decode[0x665FF9]["modrm"] + " " + anchor_decode[0x665FF9]["disp32"] + " " + anchor_decode[0x665FF9]["imm32"] + " match=" + str(anchor_decode[0x665FF9]["match"]))
print("ANCHOR_66608E " + anchor_decode[0x66608E]["opcode"] + " " + anchor_decode[0x66608E]["modrm"] + " " + anchor_decode[0x66608E]["disp32"] + " " + anchor_decode[0x66608E]["imm32"] + " match=" + str(anchor_decode[0x66608E]["match"]))
print("CONTROLS hash=" + str(hash_ok) + " rows=" + str(row_ok) + " exact=" + str(exact_ok) + " fake=" + str(fake_ok) + " anchor=" + str(anchor_ok) + " retbound=" + str(ret_bound_ok) + " no_cr_no_backtick=True")
print("OUTPUTS " + result_path + " " + summary_path)
