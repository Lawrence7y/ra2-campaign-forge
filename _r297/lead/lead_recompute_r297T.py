#!/usr/bin/env python3
"""R297T lead-side independent recomputation with positive and negative controls."""
import hashlib
import json
import os
import pefile
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")

BODIES = ["49db6a", "5a6502", "5a82d2", "6263cd", "626791", "626998",
          "626aac", "626c5e", "626d97", "627017", "62716a", "697097"]
FAKE_BODIES = ["49db6b", "5a6503", "5a82d3", "6263ce", "626792", "626999",
               "626aad", "626c5f", "626d98", "627018", "62716b", "697098"]
ANCHORS = ["49df1d", "49e134", "5a65ba", "5a8376", "626423", "6267f8",
           "6269e4", "626b06", "626caa", "626de6", "62706d", "62719f", "697355"]
SLOT0 = ["49ee10", "49f040", "49eff0", "49efa0"]
SLOT0_FAKE = ["49ee11", "49f041", "49eff1", "49efa1"]
VT = {"0x7e5bc4": "DVPAD", "0x7e5be4": "DVPADPTR", "0x7e5c04": "VPADPTR", "0x7e5c24": "VPAD"}
BASE = {"0x7e5bc4": "0x7e5c24", "0x7e5be4": "0x7e5c04", "0x7e5c04": "", "0x7e5c24": ""}

checks = []
def chk(name, ok, detail=""):
    checks.append((name, bool(ok), detail))

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SYM_SHA = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
chk("tsv_sha", sha(TSV) == TSV_SHA)
chk("pe_sha", sha(PE) == PE_SHA)
chk("sym_sha", sha(SYM) == SYM_SHA)

pe = pefile.PE(PE)
ib = pe.OPTIONAL_HEADER.ImageBase
raw = open(PE, "rb").read()
sections = []
for sec in pe.sections:
    nm = sec.Name.rstrip(b"\0").decode("ascii", "replace")
    sections.append((nm, sec.VirtualAddress, sec.PointerToRawData,
                     sec.SizeOfRawData, max(sec.Misc_VirtualSize, sec.SizeOfRawData)))
chk("imagebase", ib == 0x400000, hex(ib))

def rd(va, n):
    r = va - ib
    for nm, va0, fo, sz, vsz in sections:
        if va0 <= r < va0 + vsz:
            off = fo + r - va0
            if off + n <= len(raw) and off + n <= fo + sz:
                return raw[off:off + n]
    return b""

def word(va):
    b = rd(va, 4)
    return struct.unpack("<I", b)[0] if len(b) == 4 else None

sym = json.load(open(SYM, encoding="utf-8"))
classes = sym["classes"]
for vt_hex in VT:
    recs = [c for c in classes.values()
            if str(c.get("vtable_va", "")).lower() == vt_hex[2:].rjust(8, "0")]
    chk("sym_record_" + vt_hex, len(recs) == 1, str(len(recs)))
    if not recs:
        continue
    c = recs[0]
    va = int(vt_hex, 16)
    col = word(va - 4)
    td = word(col + 12) if col else None
    name = rd(td + 8, 96).split(b"\0")[0].decode("latin1", "replace") if td else ""
    chk("col_" + vt_hex, col == int(c["col_va"], 16), hex(col or 0))
    chk("td_" + vt_hex, td == int(c["type_descriptor_va"], 16), hex(td or 0))
    chk("slot_count_" + vt_hex, c["vfunc_count"] == 7)
    pe_slots = [word(va + 4 * i) for i in range(7)]
    js_slots = [int(x, 16) for x in c["vfuncs"]]
    chk("slots_" + vt_hex, pe_slots == js_slots, str(pe_slots))
    chk("plus1_vt_" + vt_hex, rd(va, 28) != rd(va + 1, 28))
    chk("plus1_col_" + vt_hex, rd(col, 16) != rd(col + 1, 16) if col else False)
    chk("inline_nonempty_" + vt_hex, name.startswith(".?AV"), name)

all_tokens = set(BODIES + FAKE_BODIES + SLOT0 + SLOT0_FAKE + ANCHORS)
token_hits = {t: 0 for t in all_tokens}
token_rows = {t: [] for t in all_tokens}
address_rows = {t: [] for t in all_tokens}
call_e8 = {t: 0 for t in BODIES + FAKE_BODIES}
op_call = {t: 0 for t in BODIES + FAKE_BODIES}
op_jmp = {t: 0 for t in BODIES + FAKE_BODIES}
op_branch = {t: 0 for t in BODIES + FAKE_BODIES}
indirect_call = {t: 0 for t in BODIES + FAKE_BODIES}
indirect_jmp = {t: 0 for t in BODIES + FAKE_BODIES}
e8_7c8e17 = 0
e8_7c8e18 = 0
indirect_rows = 0
indirect_first = []
op_7e5bc4 = 0
op_7e5bc5 = 0
slot0_addr_rows = {t: [] for t in SLOT0}
rows_total = 0
with open(TSV, encoding="utf-8", errors="replace") as fh:
    for lineno, line in enumerate(fh, 1):
        rows_total += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        addr_s, bts, mnem, operands = parts[0], parts[1], parts[2], parts[3]
        addr = int(addr_s, 16)
        if mnem.startswith("call") and operands.startswith("dword ptr"):
            indirect_rows += 1
            if len(indirect_first) < 10:
                indirect_first.append((lineno, addr_s, bts, mnem, operands))
        elif mnem.startswith("jmp") and operands.startswith("dword ptr"):
            indirect_rows += 1
            if len(indirect_first) < 10:
                indirect_first.append((lineno, addr_s, bts, mnem, operands))
        if len(bts) >= 10 and bts.startswith("e8"):
            target = (addr + 5 + struct.unpack("<i", bytes.fromhex(bts[2:10]))[0]) & 0xffffffff
            if target == 0x7c8e17:
                e8_7c8e17 += 1
            if target == 0x7c8e18:
                e8_7c8e18 += 1
            for t in BODIES + FAKE_BODIES:
                if target == int(t, 16):
                    call_e8[t] += 1
        low = addr_s.lower()
        if low in address_rows and len(address_rows[low]) < 10:
            address_rows[low].append((lineno, addr_s, bts, mnem, operands))
        for t in all_tokens:
            if t in operands:
                token_hits[t] += 1
                if len(token_rows[t]) < 30:
                    token_rows[t].append((lineno, addr_s, bts, mnem, operands))
                if t in BODIES + FAKE_BODIES:
                    if mnem.startswith("call"):
                        op_call[t] += 1
                        if operands.startswith("dword ptr"):
                            indirect_call[t] += 1
                    elif mnem.startswith("jmp"):
                        op_jmp[t] += 1
                        if operands.startswith("dword ptr"):
                            indirect_jmp[t] += 1
                    elif mnem.startswith("j"):
                        op_branch[t] += 1
        if "0x7e5bc4" in operands:
            op_7e5bc4 += 1
        if "0x7e5bc5" in operands:
            op_7e5bc5 += 1
        for t in SLOT0:
            if addr_s.lower() == t:
                if len(slot0_addr_rows[t]) < 40:
                    slot0_addr_rows[t].append((lineno, addr_s, bts, mnem, operands))

chk("rows_total", rows_total == 1392706, str(rows_total))
chk("e8_7c8e17_control", e8_7c8e17 == 2832, str(e8_7c8e17))
chk("e8_7c8e18_fake_zero", e8_7c8e18 == 0, str(e8_7c8e18))
chk("op_7e5bc4_control", op_7e5bc4 == 13, str(op_7e5bc4))
chk("op_7e5bc5_fake_zero", op_7e5bc5 == 0, str(op_7e5bc5))
chk("indirect_rows_present", indirect_rows > 0, str(indirect_rows))
for t in BODIES:
    chk("body_called_" + t, call_e8[t] == 0 and op_call[t] == 0 and indirect_call[t] == 0,
        "%d/%d/%d" % (call_e8[t], op_call[t], indirect_call[t]))
    chk("body_jumped_" + t, op_jmp[t] == 0 and indirect_jmp[t] == 0,
        "%d/%d" % (op_jmp[t], indirect_jmp[t]))
    chk("body_row_count_" + t, len(token_rows[t]) == token_hits[t], str(token_hits[t]))
    va = int(t, 16)
    b = rd(va, 1)
    row = next((r for r in address_rows[t] if r[1].lower() == t), None)
    chk("body_pe_nonzero_" + t, b != b"" and row is not None and
        b == bytes.fromhex(row[2][:2]), b.hex())
for t in FAKE_BODIES:
    chk("fake_body_zero_" + t, token_hits[t] == 0, str(token_hits[t]))
for t in ANCHORS:
    va = int(t, 16)
    anchor_rows = address_rows[t]
    chk("anchor_pe_nonzero_" + t, rd(va, 1) != b"" and len(anchor_rows) > 0 and
        rd(va, 1) == bytes.fromhex(anchor_rows[0][2][:2]))
for t in SLOT0:
    chk("slot0_zero_refs_" + t, token_hits[t] == 0 or all(
        m in ("push", "mov", "call", "ret", "jmp", "nop", "lea", "cmp", "test", "add", "sub", "xor", "and", "or", "movzx")
        for _, _, _, m, _ in token_rows[t]), str(token_hits[t]))
    chk("slot0_has_entry_" + t, len(slot0_addr_rows[t]) > 0, str(len(slot0_addr_rows[t])))
    row = slot0_addr_rows[t][0]
    chk("slot0_push_" + t, row[3] == "push" and row[4] == "esi", row[3] + " " + row[4])
    va = int(t, 16)
    chk("slot0_pe_match_" + t, rd(va, len(row[2]) // 2) == bytes.fromhex(row[2]),
        rd(va, len(row[2]) // 2).hex())
for t in SLOT0_FAKE:
    chk("slot0_fake_zero_" + t, token_hits[t] == 0, str(token_hits[t]))

out = []
out.append("R297T lead independent recomputation")
out.append("CHECKS %d PASS %d FAIL %d" % (len(checks), sum(1 for _, ok, _ in checks if ok), sum(1 for _, ok, _ in checks if not ok)))
for name, ok, detail in checks:
    out.append("%s %s %s" % ("PASS" if ok else "FAIL", name, detail))
out.append("E8_7C8E17 %d FAKE %d OP_7E5BC4 %d FAKE %d INDIRECT_ROWS %d" %
           (e8_7c8e17, e8_7c8e18, op_7e5bc4, op_7e5bc5, indirect_rows))
for r in indirect_first:
    out.append("INDIRECT_FIRST " + " | ".join(str(x) for x in r))
for t in BODIES:
    out.append("BODY %s hits=%d e8=%d op_call=%d op_jmp=%d branch=%d ind_call=%d ind_jmp=%d" %
               (t, token_hits[t], call_e8[t], op_call[t], op_jmp[t], op_branch[t], indirect_call[t], indirect_jmp[t]))
    for r in token_rows[t][:8]:
        out.append(" ROW " + " | ".join(str(x) for x in r))
for t in SLOT0:
    out.append("SLOT0 %s addr_rows=%d token_hits=%d first=%s" %
               (t, len(slot0_addr_rows[t]), token_hits[t],
                " | ".join(str(x) for x in slot0_addr_rows[t][0]) if slot0_addr_rows[t] else ""))
for vt_hex in VT:
    va = int(vt_hex, 16)
    out.append("VT %s col=%s td=%s slots=%s" %
               (vt_hex, hex(word(va - 4) or 0), hex(word((word(va - 4) or 0) + 12) or 0),
                " ".join(hex(word(va + 4 * i) or 0) for i in range(7))))
text = "\n".join(out) + "\n"
path = os.path.join(ROOT, "_r297/lead/lead_recompute_r297T.txt")
with open(path, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print(text)
