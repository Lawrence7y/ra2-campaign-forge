#!/usr/bin/env python3
"""R320AUD independent evidence collector.

Single-command, read-only audit of gamemd.exe. Uses raw byte scans for tokens
and E8/E9 rel32 xrefs, plus bounded capstone detail windows for disassembly.
No executor script or JSON is consulted.
"""
import hashlib
import os
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_INS_CALL, X86_INS_JMP, X86_INS_PUSH, X86_INS_RET

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
HERE = os.path.dirname(os.path.abspath(__file__))
REPORT = os.path.join(HERE, "AUDIT_REPORT.txt")

L = []


def emit(s=""):
    print(s)
    L.append(str(s))


def verdict(ok):
    return "PASS" if ok else "FAIL"


pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
emit("IMAGE_BASE = 0x%x" % base)
emit("FILE_SHA256 = %s" % hashlib.sha256(open(EXE, "rb").read()).hexdigest())

secs = {}
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\x00")
    secs[name] = {
        "va": base + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "off": s.PointerToRawData,
        "size": s.SizeOfRawData,
        "vsz": s.Misc_VirtualSize,
    }
    emit("SECTION %-8s VA=0x%08x RAW_OFF=0x%06x SIZE=0x%06x VSZ=0x%06x" % (
        name, base + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData,
        s.Misc_VirtualSize))
TARGET_SECS = [".text", ".rdata", ".data"]
emit("")

blob = open(EXE, "rb").read()


def sec_slice(name):
    d = secs[name]
    return blob[d["off"]:d["off"] + d["size"]]


def va_of(name, idx):
    return secs[name]["va"] + idx


def find_all(name, tok):
    data = sec_slice(name)
    hits = []
    p = data.find(tok)
    while p >= 0:
        hits.append((va_of(name, p), p))
        p = data.find(tok, p + 1)
    return hits


def scan_xrefs(name, opcodes, target_set):
    """Raw scan: every byte equal to E8/E9, rel32 from next byte."""
    data = sec_slice(name)
    out = []
    for i, b in enumerate(data):
        if b in opcodes and i + 5 <= len(data):
            rel = struct.unpack_from("<i", data, i + 1)[0]
            va = va_of(name, i)
            target = va + 5 + rel
            if target in target_set:
                out.append((va, b, target))
    return out


def all_xrefs(name, opcodes):
    data = sec_slice(name)
    out = []
    for i, b in enumerate(data):
        if b in opcodes and i + 5 <= len(data):
            rel = struct.unpack_from("<i", data, i + 1)[0]
            va = va_of(name, i)
            out.append((va, b, va + 5 + rel))
    return out


def read_va(va, n):
    for name in TARGET_SECS:
        d = secs[name]
        if d["va"] <= va and va + n <= d["va"] + d["size"]:
            off = d["off"] + (va - d["va"])
            return blob[off:off + n]
    return None


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

emit("=== A1: no LE dword tokens for 0x7cf768/0x7cf762 in .text/.rdata/.data ===")
# Two readings are checked: (a) the literal byte strings printed in the card,
# (b) the mathematically correct little-endian encodings of the two VAs.
a1_results = {}
for label, tok in (
    ("literal 68c57c00", bytes.fromhex("68c57c00")),
    ("literal 62c57c00", bytes.fromhex("62c57c00")),
    ("LE(0x7cf768)", struct.pack("<I", 0x7cf768)),
    ("LE(0x7cf762)", struct.pack("<I", 0x7cf762)),
):
    emit("TOKEN %s bytes=%s" % (label, tok.hex()))
    tot = 0
    for name in TARGET_SECS:
        hits = find_all(name, tok)
        tot += len(hits)
        emit("  .%s hits=%d %s" % (name.lstrip("."), len(hits),
             ["0x%x" % v for v, _ in hits]))
    a1_results[label] = tot
for val in (0x7cf768, 0x7cf762):
    tok = bytes([0x68]) + struct.pack("<I", val)
    hits = find_all(".text", tok)
    emit("  push-imm form 68+%s in .text hits=%d %s" % (
        struct.pack("<I", val).hex(), len(hits),
        ["0x%x" % v for v, _ in hits]))
a1_ok = all(v == 0 for v in a1_results.values())
emit("  NOTE: printed token 68c57c00/62c57c00 is not LE of 0x7cf768/0x7cf762")
emit("        (correct LE is 68f77c00/62f77c00); both readings scanned, all zero.")

emit("")
emit("=== A2: no E8/E9 rel32 xref to 0x7cf768 / 0x7cf762 ===")
a2_targets = {0x7cf768, 0x7cf762}
a2_hits = []
for name in TARGET_SECS:
    hs = scan_xrefs(name, (0xE8, 0xE9), a2_targets)
    emit("  .%s hits=%d %s" % (name.lstrip("."), len(hs),
         ["(0x%x,%02x->0x%x)" % h for h in hs]))
    a2_hits += hs
extra_secs = [n for n in secs if n not in TARGET_SECS]
extra_hits = []
for name in extra_secs:
    hs = scan_xrefs(name, (0xE8, 0xE9), a2_targets)
    emit("  .%s hits=%d %s" % (name.lstrip("."), len(hs),
         ["(0x%x,%02x->0x%x)" % h for h in hs]))
    extra_hits += hs
a2_ok = (len(a2_hits) == 0 and len(extra_hits) == 0)
emit("  all sections scanned: %s" % ", ".join(secs.keys()))

emit("")
emit("=== A3: store to 0x87c584 and five exact dword hits ===")
tok_a3 = bytes.fromhex("a384c58700")
a3_exact = find_all(".text", tok_a3)
emit("  exact 5-byte token a384c58700 hits in .text: %s" % ["0x%x" % v for v, _ in a3_exact])
# byte layout: a3 opcode at 0x7cf778, dword operand 84c58700 at 0x7cf779
a3_exact_ok = ([v for v, _ in a3_exact] == [0x7cf778])
w = read_va(0x7cf778, 6)
emit("  bytes at 0x7cf778: %s" % (w.hex() if w else "UNAVAILABLE"))
emit("  bytes at 0x7cf779: %s" % ((read_va(0x7cf779, 5) or b"").hex()))
a3_store_ok = False
if w:
    for insn in md.disasm(w, 0x7cf778):
        emit("  disasm 0x%x: %s %s" % (insn.address, insn.mnemonic, insn.op_str))
        if insn.address == 0x7cf778:
            a3_store_ok = (insn.mnemonic == "mov" and
                           insn.op_str == "dword ptr [0x87c584], eax")
        break
tok_dw = struct.pack("<I", 0x87c584)
dw_hits = find_all(".text", tok_dw)
emit("  LE dword 84c58700 hits in .text: %d %s" % (
    len(dw_hits), ["0x%x" % v for v, _ in dw_hits]))
for va, _ in dw_hits:
    ctx = read_va(va - 1, 6)
    emit("    ctx at 0x%x: %s" % (va, ctx.hex() if ctx else "UNAVAILABLE"))
dw_expected = [0x7c9475, 0x7cf763, 0x7cf779, 0x7d0f9c, 0x7d339d]
a3_dw_ok = ([v for v, _ in dw_hits] == dw_expected)
a3_ok = a3_exact_ok and a3_store_ok and a3_dw_ok
emit("  NOTE: claim cites 0x7cf779 as token location; the a3 opcode is at 0x7cf778")
emit("        and the dword operand 84c58700 is at 0x7cf779 (operand-address convention).")
emit("        Five dword hits at the claimed addresses: %s" % verdict(a3_dw_ok))

emit("")
emit("=== B1: body 0x7c946e ends ret c3 at 0x7c94bb, no E8/E9 to 0x7c9442 ===")
b1_bytes_at_ret = read_va(0x7c94bb, 1)
emit("  byte at 0x7c94bb = %s" % (b1_bytes_at_ret.hex() if b1_bytes_at_ret else "UNAVAILABLE"))
b1_window = read_va(0x7c946e, 0x80)
b1_calls = []
b1_refs_442 = []
b1_rets = []
if b1_window:
    emit("  window 0x7c946e..0x7c94ee length=%d" % len(b1_window))
    for insn in md.disasm(b1_window, 0x7c946e):
        if insn.mnemonic == "ret":
            b1_rets.append(insn.address)
        if insn.bytes and insn.bytes[0] in (0xE8, 0xE9):
            rel = struct.unpack("<i", bytes(insn.bytes[1:5]))[0]
            tgt = insn.address + insn.size + rel
            emit("  BR 0x%x %02x -> 0x%x (%s %s)" % (
                insn.address, insn.bytes[0], tgt, insn.mnemonic, insn.op_str))
            if insn.bytes[0] == 0xE8:
                b1_calls.append(tgt)
            if tgt == 0x7c9442:
                b1_refs_442.append(insn.address)
        if insn.address >= 0x7c94bb + 1:
            break
emit("  first ret = %s" % ("0x%x" % b1_rets[0] if b1_rets else "NONE"))
emit("  E8 targets in body: %s" % ["0x%x" % t for t in b1_calls])
emit("  E8/E9 refs to 0x7c9442 in body: %s" % ["0x%x" % t for t in b1_refs_442])
b1_ok = (b1_bytes_at_ret == b"\xc3" and
         bool(b1_rets) and b1_rets[0] == 0x7c94bb and
         len(b1_refs_442) == 0 and
         b1_calls == [0x7cd9f5, 0x7cfb13, 0x7cda56])

emit("")
emit("=== B2: body 0x7c9442 begins 837c2404e0 and E8 at 0x7c944d -> 0x7c946e ===")
b2_bytes = read_va(0x7c9442, 0x40)
emit("  bytes at 0x7c9442: %s" % (b2_bytes[:14].hex() if b2_bytes else "UNAVAILABLE"))
b2_prefix_ok = (b2_bytes is not None and b2_bytes[:5] == bytes.fromhex("837c2404e0"))
b2_e8_ok = False
if b2_bytes:
    for insn in md.disasm(b2_bytes[:0x30], 0x7c9442):
        emit("  disasm 0x%x: %s %s" % (insn.address, insn.mnemonic, insn.op_str))
        if insn.address == 0x7c944d and insn.bytes[0] == 0xE8:
            rel = struct.unpack("<i", bytes(insn.bytes[1:5]))[0]
            tgt = insn.address + insn.size + rel
            emit("  E8 at 0x7c944d raw rel=%d target=0x%x" % (rel, tgt))
            b2_e8_ok = (tgt == 0x7c946e)
b2_ok = b2_prefix_ok and b2_e8_ok

emit("")
emit("=== B3: raw E8 xrefs to 0x7c9442 across .text ===")
e8_all = all_xrefs(".text", (0xE8,))
# raw scan over all sections for completeness
e8_all_secs = []
for name in TARGET_SECS:
    e8_all_secs += [(name, v, op, t) for v, op, t in all_xrefs(name, (0xE8,)) if t == 0x7c9442]
emit("  E8->0x7c9442 in .text: %s" % ["0x%x" % v for v, op, t in e8_all if t == 0x7c9442])
emit("  E8->0x7c9442 all sections: %s" % [
    ".%s:0x%x" % (n, v) for n, v, op, t in e8_all_secs])
b3_xrefs = [v for v, op, t in e8_all if t == 0x7c9442]
b3_set_ok = (b3_xrefs == [0x7c8e1d, 0x7c943a])
b3_push_results = {}
for va in b3_xrefs:
    ctx = read_va(va - 8, 8)
    prev = read_va(va - 4, 4)
    emit("  xref 0x%x bytes[-8:]: %s bytes[-4:]: %s" % (
        va, ctx.hex() if ctx else "NA", prev.hex() if prev else "NA"))
    if ctx:
        for insn in md.disasm(ctx, va - 8):
            emit("    disasm(ctx) 0x%x: %s %s" % (insn.address, insn.mnemonic, insn.op_str))
    push_dec = list(md.disasm(prev, va - 4)) if prev else []
    for insn in push_dec:
        emit("    disasm(prev) 0x%x: %s %s" % (insn.address, insn.mnemonic, insn.op_str))
    push_ins_ok = (len(push_dec) == 1 and push_dec[0].mnemonic == "push" and
                   "esp + 8" in push_dec[0].op_str)
    push_ok = (prev == bytes.fromhex("ff742408") and push_ins_ok)
    b3_push_results[va] = push_ok
    emit("    final push dword ptr [esp+8] = %s" % verdict(push_ok))
b3_ok = b3_set_ok and all(b3_push_results.values()) and len(b3_push_results) == 2

emit("")
emit("=== CONTROLS ===")
# POS-BYTE: known token must be found by the same byte scanner
pos_byte = find_all(".text", bytes.fromhex("a384c58700"))
c_pos_byte = (len(pos_byte) == 1 and pos_byte[0][0] == 0x7cf778)
emit("CTRL-POS-BYTE a384c58700 found at 0x7cf778: %s" % verdict(c_pos_byte))
# NEG-BYTE: impossible token must have zero hits in all three sections
neg_tok = bytes.fromhex("deadbeeffeedface")
neg_hits = sum(len(find_all(n, neg_tok)) for n in TARGET_SECS)
c_neg_byte = (neg_hits == 0)
emit("CTRL-NEG-BYTE deadbeeffeedface hits=%d: %s" % (neg_hits, verdict(c_neg_byte)))
# POS-XREF: known E8 at 0x7c944d -> 0x7c946e must be found by raw xref scanner
pos_x = scan_xrefs(".text", (0xE8,), {0x7c946e})
emit("  POS-XREF raw hits: %s" % ["0x%x" % v for v, op, t in pos_x])
c_pos_xref = any(v == 0x7c944d for v, op, t in pos_x)
emit("CTRL-POS-XREF E8 at 0x7c944d -> 0x7c946e: %s" % verdict(c_pos_xref))
# NEG-XREF: adjacent non-target must have zero xrefs
neg_x = scan_xrefs(".text", (0xE8, 0xE9), {0x7c946f})
c_neg_xref = (len(neg_x) == 0)
emit("CTRL-NEG-XREF xrefs to 0x7c946f hits=%d: %s" % (len(neg_x), verdict(c_neg_xref)))
# POS-DIS: synthetic bounded window with known call/ret
syn = bytes.fromhex("e800000000c3")
syn_dec = list(md.disasm(syn, 0x70000000))
syn_ok = (len(syn_dec) == 2 and syn_dec[0].mnemonic == "call" and
          syn_dec[0].operands[0].imm == 0x70000005 and
          syn_dec[1].mnemonic == "ret")
emit("CTRL-POS-DIS synthetic call/ret decode: %s" % verdict(syn_ok))
# NEG-DIS: synthetic NOP window must contain no call/jmp/ret
syn2 = bytes.fromhex("9090909090")
syn2_dec = list(md.disasm(syn2, 0x71000000))
syn2_ok = all(i.mnemonic not in ("call", "jmp", "ret") for i in syn2_dec)
emit("CTRL-NEG-DIS synthetic nop window has no branch/ret: %s" % verdict(syn2_ok))

emit("")
emit("=== VERDICTS ===")
claims = [
    ("A1", a1_ok), ("A2", a2_ok), ("A3", a3_ok),
    ("B1", b1_ok), ("B2", b2_ok), ("B3", b3_ok),
]
controls = [
    ("CTRL-POS-BYTE", c_pos_byte), ("CTRL-NEG-BYTE", c_neg_byte),
    ("CTRL-POS-XREF", c_pos_xref), ("CTRL-NEG-XREF", c_neg_xref),
    ("CTRL-POS-DIS", syn_ok), ("CTRL-NEG-DIS", syn2_ok),
]
for k, v in claims + controls:
    emit("%-14s %s" % (k, verdict(v)))
emit("OVERALL %s" % verdict(all(v for k, v in claims + controls)))

with open(REPORT, "w", encoding="utf-8") as f:
    f.write("R320AUD independent audit report\n")
    f.write("target: %s\n" % EXE)
    f.write("sha256: %s\n" % hashlib.sha256(blob).hexdigest())
    f.write("method: independent pefile section map + raw byte scan for tokens\n")
    f.write("        and E8/E9 rel32 xrefs + bounded capstone detail windows.\n")
    f.write("        No executor script or JSON was read.\n\n")
    f.write("CLAIM VERDICTS\n")
    for k, v in claims:
        f.write("%-4s %s\n" % (k, verdict(v)))
    f.write("\nCONTROL VERDICTS\n")
    for k, v in controls:
        f.write("%-14s %s\n" % (k, verdict(v)))
    f.write("\nOVERALL %s\n" % verdict(all(v for k, v in claims + controls)))
    f.write("\nDETAIL (same text as run_output.txt)\n")
    f.write("\n".join(L) + "\n")

sys.exit(0 if all(v for k, v in claims + controls) else 1)
