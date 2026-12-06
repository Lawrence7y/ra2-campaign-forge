#!/usr/bin/env python3
"""R301I Card B: one streaming TSV pass plus bounded PE reads.
Emits all evidence to result.txt with LF only and no backticks.
"""
import hashlib
import re
import struct
from collections import deque

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r301i/cardB/result.txt"

IMAGE_BASE = 0x400000
E1 = 0x7C9442
E2 = 0x7C946E
F1 = 0x7C9443
F2 = 0x7C946F
POS_WRAPPER = 0x7C9430
POS_PUSH_ADDR = 0x7C9430
POS_CALL_ADDR = 0x7C97A1
WATCH = (0xB782C4, 0xB782C8, 0xB782C5, 0xB782C9)
TSV_EXPECT = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
PE_EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

MEM_RE = re.compile(r"\[(?:dword\s+ptr\s+)?0x([0-9a-fA-F]+)\]")
STACK_RE = re.compile(r"\[[^\]]*esp[^\]]*\]", re.I)

out = []
def W(s=""):
    s = str(s).replace("\r", "").replace(chr(96), "'")
    out.append(s)
def hx(v):
    return "0x%x" % v

# ---------- bounded PE header + section table ----------
pf = open(PE, "rb")
head = pf.read(0x500)
peoff = struct.unpack_from("<I", head, 0x3c)[0]
assert head[peoff:peoff + 4] == b"PE\0\0"
nsec = struct.unpack_from("<H", head, peoff + 6)[0]
optsz = struct.unpack_from("<H", head, peoff + 20)[0]
sect_off = peoff + 24 + optsz
if sect_off + 40 * nsec > len(head):
    pf.seek(sect_off)
    head = head + pf.read(40 * nsec)
sections = []
for i in range(nsec):
    o = sect_off + 40 * i
    name = head[o:o + 8].rstrip(b"\0").decode("latin1")
    vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", head, o + 8)
    sections.append((name, vaddr, vsize, rawsize, rawptr))

def va_window(va, nbytes):
    rva = va - IMAGE_BASE
    assert rva >= 0
    for name, vaddr, vsize, rawsize, rawptr in sections:
        lo, hi = vaddr, vaddr + max(vsize, rawsize)
        if lo <= rva < hi:
            delta = rva - vaddr
            assert delta < rawsize, "not raw backed"
            off = rawptr + delta
            assert off == va - IMAGE_BASE, "direct mapping failed"
            assert rawptr <= off < rawptr + rawsize
            pf.seek(off)
            return name, off, pf.read(nbytes)
    raise AssertionError("VA outside PE section: " + hx(va))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
wins = {}
for va in (E1, E2):
    sec, off, buf = va_window(va, 64)
    wins[va] = (sec, off, buf)

# ---------- one streaming TSV pass ----------
th = hashlib.sha256()
bodies = {E1: [], E2: []}
collecting = {E1: False, E2: False}
e8 = {}
context = {}
operand_global = {a: [] for a in WATCH}
pos_push = None
prev = deque(maxlen=3)
nrows = 0

with open(TSV, "rb") as tf:
    for lineno, raw in enumerate(tf, 1):
        th.update(raw)
        line = raw.rstrip(b"\r\n").decode("utf-8", "replace")
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        a_s, rb, mnem, ops = parts[0], parts[1], parts[2], "\t".join(parts[3:])
        try:
            addr = int(a_s, 16)
        except ValueError:
            continue
        nrows += 1
        rec = (lineno, addr, rb, mnem, ops)

        if len(rb) == 10 and rb[:2].lower() == "e8":
            try:
                rel = struct.unpack("<i", bytes.fromhex(rb[2:]))[0]
                tgt = (addr + 5 + rel) & 0xffffffff
                e8.setdefault(tgt, []).append(rec)
                if tgt in (E1, E2, POS_WRAPPER):
                    context[(tgt, addr)] = [tuple(p) for p in prev]
            except Exception:
                pass

        for entry in (E1, E2):
            if not collecting[entry]:
                if addr == entry:
                    bodies[entry] = [rec]
                    collecting[entry] = True
                    if mnem == "ret":
                        collecting[entry] = False
                continue
            bodies[entry].append(rec)
            if mnem == "ret":
                collecting[entry] = False

        hits = set(int(x, 16) for x in MEM_RE.findall(ops))
        for a in WATCH:
            if a in hits:
                operand_global[a].append(rec)
        if addr == POS_PUSH_ADDR and mnem == "push" and 0xB782C4 in hits:
            pos_push = rec

        prev.append(rec)

tsv_digest = th.hexdigest()

# ---------- PE hash in bounded chunks ----------
ph = hashlib.sha256()
pf.seek(0)
while True:
    chunk = pf.read(1 << 20)
    if not chunk:
        break
    ph.update(chunk)
pe_digest = ph.hexdigest()
# Keep pf open: the item-2 raw body windows are re-read from bounded seeks below.

def body_meta(entry):
    br = bodies[entry]
    assert br and br[0][1] == entry and br[-1][3] == "ret"
    return br[0][1], br[-1][1], len(br), sum(len(r[2]) // 2 for r in br)

def body_ids(entry):
    return set((r[0], r[1]) for r in bodies[entry])

# ---------- emit ----------
W("=== R301I CARD B EVIDENCE ===")
W("TSV=%s" % TSV)
W("PE=%s" % PE)
W("TSV rows read=%d" % nrows)
W("TSV sha256=%s expected=%s match=%s" % (tsv_digest, TSV_EXPECT, tsv_digest == TSV_EXPECT))
W("PE sha256=%s expected=%s match=%s" % (pe_digest, PE_EXPECT, pe_digest == PE_EXPECT))
W("image_base=%s" % hx(IMAGE_BASE))
W("sections=%s" % "; ".join("%s va=%s vsize=%s rawsize=%s rawptr=%s" %
  (n, hx(v), hx(vs), hx(rs), hx(rp)) for n, v, vs, rs, rp in sections))
W("")

W("=== ITEM 1: BOUNDED PE WINDOWS AND LOCAL DECODE ===")
for va in (E1, E2):
    sec, off, buf = wins[va]
    W("VA=%s section=%s file_offset=%s direct_offset=%s" % (hx(va), sec, hx(off), hx(va - IMAGE_BASE)))
    W("raw64=%s" % buf.hex())
    for ins in md.disasm(buf, va):
        W("  dec %s %s %s %s" % (hx(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str))
W("")

W("=== ITEM 2: STRICT FIRST-RET BODIES FROM TSV ===")
for entry in (E1, E2):
    start, end, rows, blen = body_meta(entry)
    sec, off, buf = va_window(entry, blen)
    W("entry=%s range=%s..%s strict_rows=%d summed_byte_length=%d pe_raw=%s" %
      (hx(entry), hx(start), hx(end), rows, blen, buf.hex()))
    W("lineno | addr | bytes | mnemonic | operands")
    for lineno, addr, rb, mnem, ops in bodies[entry]:
        W("%d | %s | %s | %s | %s" % (lineno, hx(addr), rb, mnem, ops))
    W("")

W("=== ITEM 3: STACK OPERANDS, BOUND, CALL AND EAX HANDLING IN 0x7c9442 ===")
b1 = bodies[E1]
for lineno, addr, rb, mnem, ops in b1:
    stacks = STACK_RE.findall(ops)
    if stacks:
        W("stack_row line=%d addr=%s mnem=%s operands=%s stacks=%s" %
          (lineno, hx(addr), mnem, ops, ",".join(stacks)))
for lineno, addr, rb, mnem, ops in b1:
    if mnem == "cmp" and ("-0x20" in ops.lower() or "0xffffffe0" in ops.lower()):
        W("bound_cmp line=%d addr=%s bytes=%s operands=%s" % (lineno, hx(addr), rb, ops))
for lineno, addr, rb, mnem, ops in b1:
    if "[esp + 4]" in ops or "[esp+4]" in ops:
        W("size_slot_esp4 line=%d addr=%s mnem=%s operands=%s" % (lineno, hx(addr), mnem, ops))
call_idx = None
for i, (lineno, addr, rb, mnem, ops) in enumerate(b1):
    if len(rb) == 10 and rb[:2].lower() == "e8":
        rel = struct.unpack("<i", bytes.fromhex(rb[2:]))[0]
        tgt = (addr + 5 + rel) & 0xffffffff
        W("e8_in_body1 src=%s bytes=%s rel=%d target=%s" % (hx(addr), rb, rel, hx(tgt)))
        if tgt == E2:
            call_idx = i
assert call_idx is not None
W("allocator_call_index=%d allocator_call_addr=%s" % (call_idx, hx(b1[call_idx][1])))
W("post_call_eax_and_return_rows:")
for lineno, addr, rb, mnem, ops in b1[call_idx + 1:]:
    W("  %s %s %s %s" % (hx(addr), rb, mnem, ops))
W("READING: success path keeps eax from 0x7c946e and jumps to ret at 0x7c946d;")
W("mismatch path calls 0x7d06e8 with [esp+4] and loops back to 0x7c9449;")
W("bound-exceed path reaches xor eax,eax at 0x7c946b before ret.")
W("")
W("=== ITEM 3B: STRICT E8 TARGETS IN BOTH BODIES RECOMPUTED FROM RAW BYTES ===")
for entry in (E1, E2):
    for lineno, addr, rb, mnem, ops in bodies[entry]:
        if len(rb) == 10 and rb[:2].lower() == "e8":
            rel = struct.unpack("<i", bytes.fromhex(rb[2:]))[0]
            tgt = (addr + 5 + rel) & 0xffffffff
            W("body=%s src=%s bytes=%s rel=%d target=%s" % (hx(entry), hx(addr), rb, rel, hx(tgt)))
W("")

W("=== ITEM 4: WHOLE-CORPUS EXACT E8 IN-EDGE CENSUS ===")
for t in (E1, E2, F1, F2, POS_WRAPPER):
    srcs = e8.get(t, [])
    W("target=%s count=%d sources=%s" % (hx(t), len(srcs), ", ".join(hx(r[1]) for r in srcs)))
    for lineno, addr, rb, mnem, ops in srcs:
        W("  edge line=%d src=%s bytes=%s %s %s" % (lineno, hx(addr), rb, mnem, ops))
W("context_for_exact_edges_to_0x7c9442_and_0x7c946e:")
for t in (E1, E2):
    for lineno, addr, rb, mnem, ops in e8.get(t, []):
        W("  target=%s src=%s" % (hx(t), hx(addr)))
        for p in context.get((t, addr), []):
            W("    prev line=%d addr=%s bytes=%s %s %s" % (p[0], hx(p[1]), p[2], p[3], p[4]))
W("")

W("=== ITEM 5: WHOLE-CORPUS EXACT BRACKETED OPERAND CENSUS ===")
for a in WATCH:
    gl = operand_global[a]
    b1hits = [r for r in gl if (r[0], r[1]) in body_ids(E1)]
    b2hits = [r for r in gl if (r[0], r[1]) in body_ids(E2)]
    W("token=%s global_count=%d body_0x7c9442_count=%d body_0x7c946e_count=%d" %
      (hx(a), len(gl), len(b1hits), len(b2hits)))
    for r in gl:
        W("  hit line=%d addr=%s bytes=%s %s %s" % (r[0], hx(r[1]), r[2], r[3], r[4]))
W("")

W("=== ITEM 6: CONTROLS AND VERDICT ===")
_, _, r1, n1 = body_meta(E1)
_, _, r2, n2 = body_meta(E2)
W("C1_body1_16_rows_44_bytes=%s" % (r1 == 16 and n1 == 44))
W("C2_body1_cmp_esp4_neg20=%s" % any(r[3] == "cmp" and "-0x20" in r[4].lower() for r in b1))
W("C3_body1_call_0x7c946e=%s" % any((r[1] + 5 + struct.unpack("<i", bytes.fromhex(r[2][2:]))[0]) & 0xffffffff == E2 for r in b1 if len(r[2]) == 10 and r[2][:2].lower() == "e8"))
W("C4_positive_push_0x7c9430_b782c4=%s" % (pos_push is not None))
W("C5_positive_call_0x7c97a1_to_0x7c9430=%s" % any(r[1] == POS_CALL_ADDR for r in e8.get(POS_WRAPPER, [])))
W("C6_body2_has_two_allocation_paths=%s" % (any("0x7cfb13" in r[4] for r in bodies[E2]) and any("0x7e1278" in r[4] for r in bodies[E2])))
W("N1_fake_0x7c9443_e8_count=%d" % len(e8.get(F1, [])))
W("N2_fake_0x7c946f_e8_count=%d" % len(e8.get(F2, [])))
W("N3_body1_b782c4_hits=%d" % len([r for r in operand_global[0xB782C4] if (r[0], r[1]) in body_ids(E1)]))
W("N4_body2_b782c4_hits=%d" % len([r for r in operand_global[0xB782C4] if (r[0], r[1]) in body_ids(E2)]))
W("N5_body1_b782c8_hits=%d" % len([r for r in operand_global[0xB782C8] if (r[0], r[1]) in body_ids(E1)]))
W("N6_body2_b782c8_hits=%d" % len([r for r in operand_global[0xB782C8] if (r[0], r[1]) in body_ids(E2)]))
W("N7_fake_b782c5_global_hits=%d" % len(operand_global[0xB782C5]))
W("N8_fake_b782c9_global_hits=%d" % len(operand_global[0xB782C9]))
W("c19442_exact_e8_sources=%d c1946e_exact_e8_sources=%d" % (len(e8.get(E1, [])), len(e8.get(E2, []))))
W("VERDICT=H2")
W("REASON=0x7c9442 is a bounded allocation retry helper: cmp [esp+4],-0x20, call 0x7c946e with [esp+4], propagate eax on success, retry via 0x7d06e8 on mismatch, xor eax,eax on bound path. 0x7c946e is a genuine allocator with two allocation strategies and returns a pointer in eax. However the H1 clause that 0x7c946e has multiple independent callers is contradicted: its only exact E8 in-edge is 0x7c944d inside 0x7c9442. No array indexing or object construction is present in either strict body, so the pointer-as-array-element claim is not established by bytes alone. Therefore H2.")
W("")

pf.close()
joined = "\n".join(out) + "\n"
assert "\r" not in joined and chr(96) not in joined
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(joined)
print("wrote %s lines=%d bytes=%d" % (OUT, len(out) + 1, len(joined.encode("utf-8"))))
print("body1=%d rows %d bytes body2=%d rows %d bytes e8(0x7c9442)=%d e8(0x7c946e)=%d fakes=%d/%d" %
      (r1, n1, r2, n2, len(e8.get(E1, [])), len(e8.get(E2, [])), len(e8.get(F1, [])), len(e8.get(F2, []))))
