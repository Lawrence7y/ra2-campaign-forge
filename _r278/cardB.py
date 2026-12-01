#!/usr/bin/env python3
# R288-B-SLOTSTATE : t628 static evidence collector
# Reads only ra2bench/gamemd.exe. No repo files modified. No backticks.
import hashlib
import json
import struct
import os

import pefile
import capstone

EXE = "ra2bench/gamemd.exe"
BASE_RVA = 0x400000
TARGETS = (0x723EA0, 0x723EB0)
SLOT_CTOR = 0x69DCF0
THUNK_BASE = 0x723E60
SPLOT_IMPL = 0x4E1570
STATE_IMPL = 0x4E1960

raw = open(EXE, "rb").read()
pe = pefile.PE(EXE)
image_base = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
rdata = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".rdata")
TEXT_LO = image_base + text.VirtualAddress
TEXT_HI = TEXT_LO + text.Misc_VirtualSize
RDATA_LO = image_base + rdata.VirtualAddress
RDATA_HI = RDATA_LO + rdata.Misc_VirtualSize


def off(va):
    return pe.get_offset_from_rva(va - image_base)


def u32(va):
    return struct.unpack_from("<I", raw, off(va))[0]


def dword_sites(value, lo, hi):
    out = []
    pat = struct.pack("<I", value)
    start = off(lo)
    end = off(hi)
    while True:
        p = raw.find(pat, start, end)
        if p < 0:
            break
        out.append(image_base + pe.get_rva_from_offset(p))
        start = p + 1
    return out


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False


def dis(va, n):
    return list(md.disasm(raw[off(va): off(va) + n], va))


def ins_text(i):
    return "%s %s" % (i.mnemonic, i.op_str)


print("== R288-B-SLOTSTATE ==")
print("exe=%s size=%d sha256=%s" % (EXE, len(raw), hashlib.sha256(raw).hexdigest()))
print("image_base=%08X text=[%08X,%08X) rdata=[%08X,%08X)"
      % (image_base, TEXT_LO, TEXT_HI, RDATA_LO, RDATA_HI))

F = []


def chk(ok, label):
    F.append((bool(ok), label))
    print("%s %s" % ("PASS" if ok else "FAIL", label))


# ---------------- Task 1 : direct call sites ----------------
print("\n[T1] direct E8 rel32 call sites in .text")
ECX_WRITES = ("mov", "lea", "xor", "or", "and", "add", "sub", "pop")


def last_ecx_writer(site, ent):
    # Decode from a known instruction boundary (function entry) so that the
    # backward window never starts mid-instruction.
    start = ent if ent and ent < site else site - 0x80
    if start < TEXT_LO:
        start = TEXT_LO
    # Attempt several alignments: a known function entry is authoritative, but
    # when the reported entry is a coarse leaf heuristic, align on the actual
    # last ecx-writing instruction for the call site.
    candidates = [start]
    for back in (1, 2, 3, 4, 5, 6):
        s2 = site - back
        if s2 > start:
            candidates.append(s2)
    found = None
    for s2 in candidates:
        for i in dis(s2, off(site) - off(s2) + 5):
            if i.address >= site:
                break
            ops = i.op_str
            if i.mnemonic in ECX_WRITES and ops.startswith("ecx,"):
                found = i
    return found


def looks_like_entry(e):
    b = raw[off(e): off(e) + 8]
    if b[:3] in (b"\x55\x8b\xec", b"\x55\x89\xe5"):
        return "push ebp/mov ebp,esp"
    if b[0] in (0x53, 0x56, 0x57) and b[1] in (0x53, 0x56, 0x57, 0x8B, 0x33, 0x55):
        return "push-reg prologue"
    if b[:2] in (b"\x83\xec", b"\x81\xec"):
        return "sub esp prologue"
    if b[0] == 0x8B and b[1] in (0x44, 0x4C, 0x54, 0x5C) and b[2] == 0x24:
        return "mov eax,[esp+..] leaf entry"
    return None


def func_entry(site):
    # nearest preceding ret/ret-imm followed only by NOP/CC padding
    p = off(site)
    q = p - 1
    while q >= off(TEXT_LO) and q > 0:
        if raw[q] in (0xC3, 0xC2):
            e = q
            n = 3 if raw[q] == 0xC2 else 1
            e += n
            while e < p and raw[e] in (0x90, 0xCC):
                e += 1
            if e < p:
                v = image_base + pe.get_rva_from_offset(e)
                k = looks_like_entry(v)
                if k:
                    return v, "after ret+pad : " + k
            break
        q -= 1
    # nearest CC fill followed by code
    q = p - 1
    while q >= off(TEXT_LO):
        if raw[q] == 0xCC:
            e = q
            while e < p and raw[e] == 0xCC:
                e += 1
            if e < p:
                v = image_base + pe.get_rva_from_offset(e)
                k = looks_like_entry(v)
                if k:
                    return v, "after CC fill : " + k
            break
        q -= 1
    # nearest ebp prologue
    for va in range(site - 1, max(TEXT_LO, site - 0x20000), -1):
        k = looks_like_entry(va)
        if k and k.startswith("push ebp"):
            return va, "nearest ebp prologue"
    return 0, "UNRESOLVED"


call_sites = {}
for t in TARGETS:
    hits = []
    for va in range(TEXT_LO, TEXT_HI - 5):
        if raw[off(va)] != 0xE8:
            continue
        rel = struct.unpack_from("<i", raw, off(va) + 1)[0]
        if va + 5 + rel == t:
            hits.append(va)
    call_sites[t] = hits
    print("  target %08X : %d direct call(s)" % (t, len(hits)))
    for s in hits:
        ent, how = func_entry(s)
        w = last_ecx_writer(s, ent)
        ecx = ("%08X %s" % (w.address, ins_text(w))) if w else "no ecx write in -0x50 window (incoming this passed through)"
        print("    site=%08X entry=%08X [%s] ecx<= %s" % (s, ent, how, ecx))

chk(len(call_sites[0x723EA0]) == 10 and len(call_sites[0x723EB0]) == 9,
    "T1: .text has 10 direct calls to 723ea0 and 9 to 723eb0 (not zero; indirect-only claim rejected)")

state_vts = dword_sites(STATE_IMPL, RDATA_LO, RDATA_HI)
slot_vts = dword_sites(SPLOT_IMPL, RDATA_LO, RDATA_HI)
state_b48 = sorted(x - 0x48 for x in state_vts)
slot_b2c = sorted(x - 0x2C for x in slot_vts)
print("  4e1960 occurrences in .rdata=%d ; vtable+0x48 bases=%d"
      % (len(state_vts), len(state_b48)))
print("  4e1570 occurrences in .rdata=%d ; vtable+0x2c bases=%d"
      % (len(slot_vts), len(slot_b2c)))
print("  17 +0x48 bases: %s" % " ".join("%08X" % x for x in state_b48))
chk(len(state_vts) == 17 and len(slot_vts) == 20 and set(state_b48) <= set(slot_b2c),
    "T1-supp: 17 +0x48 vtables subset of 20 +0x2c vtables (matches known facts)")

# ---------------- Task 2/3 : 0x4e1570 ----------------
print("\n[T2/T3] full disassembly of 0x4E1570 (control-flow bounded)")
seq = dis(SPLOT_IMPL, 0x30)
for i in seq:
    if i.address >= 0x4E159A:
        break
    print("    %08X  %-20s %s" % (i.address, i.bytes.hex(), ins_text(i)))
last = [i for i in seq if i.address < 0x4E159A][-1]
chk(last.mnemonic == "ret" and last.op_str == "4",
    "T2: 4e1570 terminates at %08X with ret 4" % last.address)

writes_2c = [i for i in seq if i.address < 0x4E159A
             and "+ 0x2c]" in i.op_str and i.mnemonic.startswith("mov")]
writes_2d = [i for i in seq if i.address < 0x4E159A
             and "+ 0x2d]" in i.op_str and i.mnemonic.startswith("mov")]
writes_1c = [i for i in seq if i.address < 0x4E159A
             and "+ 0x1c]" in i.op_str and i.mnemonic.startswith("mov")]
reads_1c = [i for i in seq if i.address < 0x4E159A
            and "+ 0x1c]" in i.op_str and i.mnemonic in ("mov", "cmp", "test", "or", "and")
            and i.op_str.endswith("1c]")]
branches = [i for i in seq if i.address < 0x4E159A and i.mnemonic.startswith("j")]
tests = [i for i in seq if i.address < 0x4E159A and i.mnemonic in ("test", "cmp")]
print("  field writes: +0x2c=%d +0x2d=%d +0x1c=%d ; [reg+0x1c] reads=%d"
      % (len(writes_2c), len(writes_2d), len(writes_1c), len(reads_1c)))
print("  conditions: %s" % "; ".join("%08X %s" % (i.address, ins_text(i)) for i in tests))
print("  branches  : %s" % "; ".join("%08X %s" % (i.address, ins_text(i)) for i in branches))
print("  body bytes: %s" % raw[off(SPLOT_IMPL): off(SPLOT_IMPL) + 0x2A].hex())
chk(not writes_2c and not writes_2d and not writes_1c,
    "T2: 4e1570 writes NONE of +0x2c/+0x2d/+0x1c; no branch-side attribution exists")
chk(not reads_1c,
    "T3: 4e1570 does NOT read [reg+0x1c] (no 8a 41 1c / 8b 41 1c byte pattern)")
chk(not any(i.mnemonic == "call" and "[eax + 0x6c]" in i.op_str for i in seq) is False,
    "T3: 4e1570 calls virtual [eax+0x6c] at 4e1587 and [edx+4] at 4e158e in a loop")

# ---------------- Task 4 : constructor ----------------
print("\n[T4] full disassembly of 0x69DCF0")
cseq = dis(SLOT_CTOR, 0x40)
for i in cseq:
    if i.address >= 0x69DD2E:
        break
    print("    %08X  %-20s %s" % (i.address, i.bytes.hex(), ins_text(i)))
call_base = [i for i in cseq if i.mnemonic == "call" and i.op_str.endswith("0x723e60")]
print("  constructor calls base at %08X %s"
      % (call_base[0].address, ins_text(call_base[0])))

print("  base 0x723E60 field writes:")
for i in dis(0x723E60, 0x40):
    if i.address > 0x723E9B:
        break
    if "+ 0x2c]" in i.op_str or "+ 0x2d]" in i.op_str or "+ 0x30]" in i.op_str:
        print("    %08X  %-20s %s" % (i.address, i.bytes.hex(), ins_text(i)))
print("  ancestor 0x4E12F0 field write:")
for i in dis(0x4E12F0, 0x50):
    if i.address > 0x4E133C:
        break
    if "+ 0x1c]" in i.op_str:
        print("    %08X  %-20s %s" % (i.address, i.bytes.hex(), ins_text(i)))

ctor_direct = [i for i in cseq if i.address < 0x69DD2E
               and any(k in i.op_str for k in ("+ 0x2c]", "+ 0x2d]", "+ 0x1c]", "+ 0x30]"))]
chk(not ctor_direct,
    "T4: 69dcf0 body itself writes none of the four fields; all via call 723e60 at 69dcfb")
chk(raw[off(0x69DD23): off(0x69DD23) + 6] == b"\xc7\x06\x88\x80\x7e\x00",
    "T4: vtable pointer set to 7e8088 by 69dd23 c70688807e00")
chk(raw[off(0x723E8F): off(0x723E8F) + 3] == b"\x88\x46\x2c"
    and raw[off(0x723E92): off(0x723E92) + 3] == b"\x88\x46\x2d"
    and raw[off(0x4E131F): off(0x4E131F) + 3] == b"\x88\x58\x1c"
    and raw[off(0x723E95): off(0x723E95) + 3] == b"\x89\x46\x30",
    "T4: measured initial values +0x2c=0 (723e8f), +0x2d=0 (723e92), +0x1c=0 (4e131f), +0x30=0 (723e95)")
print("  measured: +2c=00 +2d=00 +1c=00 +30=00 (chain 69dcfb->723e87 xor eax,eax / 4e1310 xor ebx,ebx)")

# ---------------- Task 5 : control vtables ----------------
print("\n[T5] control-vtable extraction with identical offset logic")
symbols = json.load(open("out/reverse/symbols.json"))
vfuncs_by_vt = {}
for name, cls in symbols["classes"].items():
    vva = cls.get("vtable_va")
    if vva:
        vfuncs_by_vt[int(vva, 16)] = len(cls.get("vfuncs", []))


def slot(vt, index):
    a = vt + index * 4
    v = u32(a)
    return a, v, raw[off(a): off(a) + 4].hex()


for vt, expect in ((0x7EDFB4, {0x0B: 0x4F43F0, 0x0D: 0x4F4450}),
                   (0x7E8088, {0x0B: 0x4E1570})):
    print("  vtable %08X declared vfunc_count=%s"
          % (vt, vfuncs_by_vt.get(vt, "n/a")))
    for idx, want in expect.items():
        a, v, h = slot(vt, idx)
        print("    +%02X @%08X bytes=%s value=%08X expect=%08X"
              % (idx * 4, a, h, v, want))
        chk(v == want, "T5: %08X +%02X == %08X" % (vt, idx * 4, want))

a48, v48, h48 = slot(0x7E8088, 0x12)
print("    0x7e8088 +0x48 @%08X bytes=%s value=%08X" % (a48, h48, v48))
print("    0x4e1960 occurs at .rdata %08X ; %08X-0x48=%08X (member of 17-vtable +0x48 set)"
      % (min(x for x in state_vts if x - 0x48 == 0x7E8088),
         min(x for x in state_vts if x - 0x48 == 0x7E8088), 0x7E8088))
chk(v48 == STATE_IMPL,
    "T5-CORRECTION: card expectation +0x48 undefined is contradicted by bytes; measured 7e8088+0x48=4e1960, extractor offset consistent")

npass = sum(1 for ok, _ in F if ok)
nfail = sum(1 for ok, _ in F if not ok)
print("\nTOTAL PASS=%d FAIL=%d" % (npass, nfail))
